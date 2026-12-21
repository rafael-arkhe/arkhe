package sbi

// nrf.go implements the NRF OAuth2 token client (TS 29.510).
//
// Fix N1: the auth request body is built via a typed struct (no raw string
// concatenation), and the token TTL is guarded against underflow.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// authRequest is the typed NRF token request body (N1).
type authRequest struct {
	NfInstanceID string `json:"nfInstanceId"`
	GrantType    string `json:"grant_type"`
	NfType       string `json:"nfType"`
	Scope        string `json:"scope"`
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
}

// NrfClient is a thread-safe OAuth2 client-credentials client for the NRF.
type NrfClient struct {
	httpClient   *http.Client
	baseURL      string
	nfInstanceID string
	nfType       string
	clientSecret string

	mu       sync.RWMutex
	tokens   map[string]cachedToken
	inflight map[string]*tokenFlight
}

// NewNrfClient builds an NRF OAuth2 client (F1: clientSecret included).
func NewNrfClient(baseURL, nfInstanceID, nfType, clientSecret string) *NrfClient {
	return &NrfClient{
		httpClient: &http.Client{
			Transport: newSBITransport(),
			Timeout:   2 * time.Second,
		},
		baseURL:      baseURL,
		nfInstanceID: nfInstanceID,
		nfType:       nfType,
		clientSecret: clientSecret,
		tokens:       make(map[string]cachedToken),
		inflight:     make(map[string]*tokenFlight),
	}
}

// GetToken returns a cached access token for scope, refreshing when expired or absent.
func (c *NrfClient) GetToken(ctx context.Context, scope string) (string, error) {
	c.mu.RLock()
	if cached, ok := c.tokens[scope]; ok && cached.valid(time.Now()) {
		c.mu.RUnlock()
		return cached.accessToken, nil
	}
	c.mu.RUnlock()
	return c.refreshToken(ctx, scope)
}

func (c *NrfClient) refreshToken(ctx context.Context, scope string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}

	c.mu.Lock()
	if cached, ok := c.tokens[scope]; ok && cached.valid(time.Now()) {
		c.mu.Unlock()
		return cached.accessToken, nil
	}
	if flight, ok := c.inflight[scope]; ok {
		c.mu.Unlock()
		select {
		case <-flight.done:
			return flight.token, flight.err
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	if c.tokens == nil {
		c.tokens = make(map[string]cachedToken)
	}
	if c.inflight == nil {
		c.inflight = make(map[string]*tokenFlight)
	}
	flight := &tokenFlight{done: make(chan struct{})}
	c.inflight[scope] = flight
	c.mu.Unlock()

	var (
		tok       string
		expiresAt time.Time
		err       error
	)
	defer func() {
		c.mu.Lock()
		if err == nil && tok != "" {
			c.tokens[scope] = cachedToken{
				accessToken: tok,
				expiresAt:   expiresAt,
			}
		}
		delete(c.inflight, scope)
		c.mu.Unlock()

		flight.token = tok
		flight.err = err
		close(flight.done)
	}()

	tok, expiresAt, err = c.fetchToken(ctx, scope)
	return tok, err
}

func (c *NrfClient) fetchToken(ctx context.Context, scope string) (string, time.Time, error) {
	// N1: JSON seguro via struct, não concatenação de strings.
	reqBody := authRequest{
		NfInstanceID: c.nfInstanceID,
		GrantType:    "client_credentials",
		NfType:       c.nfType,
		Scope:        scope,
	}
	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("falha ao serializar auth request: %w", err)
	}

	url := fmt.Sprintf("%s/oauth2/token", c.baseURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("NRF request build failed: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	if c.clientSecret != "" {
		req.SetBasicAuth(c.nfInstanceID, c.clientSecret)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("NRF request failed: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return "", time.Time{}, fmt.Errorf("NRF returned %d", resp.StatusCode)
	}

	var tr tokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil {
		return "", time.Time{}, err
	}

	// N1: TTL seguro sem underflow.
	expirySec := time.Duration(tr.ExpiresIn) * time.Second
	buffer := 60 * time.Second
	if expirySec <= buffer {
		buffer = 0
	}
	expiresAt := time.Now().Add(expirySec - buffer)

	return tr.AccessToken, expiresAt, nil
}
