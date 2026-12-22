package udm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"arkhe-lcs/internal/hss"
	"arkhe-lcs/internal/subid"
)

type failingClient struct{}

func (failingClient) GetSubscriberData(ctx context.Context, imsi string) (SubscriberData, error) {
	return SubscriberData{}, ErrUnavailable
}
func (failingClient) AuthenticationInformation(ctx context.Context, imsi, snName string, n int) ([]AuthVector, error) {
	return nil, ErrUnavailable
}
func (failingClient) Name() string { return "failing" }

func TestBridgeFallsBackToLocal(t *testing.T) {
	store := hss.NewStore()
	store.Seed(hss.Subscriber{IMSI: "001010000000001", MSISDN: "5511999990001", Slice: hss.SliceInfo{SST: "1", SD: "010203"}})

	b := NewBridge(failingClient{}, NewLocal(store))
	sd, err := b.GetSubscriberData(context.Background(), "001010000000001")
	if err != nil {
		t.Fatalf("GetSubscriberData: %v", err)
	}
	if sd.Source != "local-fallback" {
		t.Errorf("source: %v", sd.Source)
	}
	if sd.MSISDN != "5511999990001" {
		t.Errorf("msisdn: %v", sd.MSISDN)
	}
	if b.Fallbacks() != 1 {
		t.Errorf("fallbacks: %d", b.Fallbacks())
	}
}

func TestBridgePrimaryServed(t *testing.T) {
	store := hss.NewStore()
	store.Seed(hss.Subscriber{IMSI: "001010000000001"})
	ok := NewLocal(store)
	b := NewBridge(ok, NewLocal(store))
	sd, err := b.GetSubscriberData(context.Background(), "001010000000001")
	if err != nil {
		t.Fatalf("GetSubscriberData: %v", err)
	}
	if sd.Source != "local" {
		t.Errorf("source: %v", sd.Source)
	}
	if b.Served() != 1 {
		t.Errorf("served: %d", b.Served())
	}
}

func TestLocalAuthVectorsDeterministic(t *testing.T) {
	store := hss.NewStore()
	store.Seed(hss.Subscriber{IMSI: "001010000000001"})
	c := NewLocal(store)
	v1, err := c.AuthenticationInformation(context.Background(), "001010000000001", "5g:mnc001.mcc001", 2)
	if err != nil {
		t.Fatalf("vectors: %v", err)
	}
	if len(v1) != 2 {
		t.Fatalf("expected 2 vectors, got %d", len(v1))
	}
	if v1[0].Rand == "" || v1[0].Autn == "" {
		t.Error("vector fields empty")
	}
	if _, err := c.GetSubscriberData(context.Background(), "missing"); !errors.Is(err, ErrSubscriberNotFound) {
		t.Errorf("expected ErrSubscriberNotFound, got %v", err)
	}
}

func TestHTTP2ClientGetSubscriberDataValidation(t *testing.T) {
	var calls atomic.Int32
	var lastPath string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		lastPath = r.URL.Path
		_ = json.NewEncoder(w).Encode(map[string]any{
			"nssai": map[string]any{
				"defaultSliceList": []map[string]any{
					{"snssai": map[string]string{"sst": "1", "sd": "010203"}},
				},
			},
		})
	}))
	defer ts.Close()

	c := NewHTTP2(ts.URL)

	// Valid numeric IMSI without prefix.
	sd, err := c.GetSubscriberData(context.Background(), "001010000000001")
	if err != nil {
		t.Fatalf("GetSubscriberData valid IMSI: %v", err)
	}
	if sd.IMSI != "001010000000001" || sd.Slice.SST != "1" {
		t.Errorf("unexpected subscriber data: %+v", sd)
	}
	if lastPath != "/nudm-sdm/v1/imsi-001010000000001/am-data" {
		t.Errorf("unexpected path: %q", lastPath)
	}

	// Valid numeric IMSI with imsi- prefix.
	sd, err = c.GetSubscriberData(context.Background(), "imsi-001010000000001")
	if err != nil {
		t.Fatalf("GetSubscriberData prefixed IMSI: %v", err)
	}
	if sd.IMSI != "001010000000001" {
		t.Errorf("unexpected IMSI: %q", sd.IMSI)
	}
	if lastPath != "/nudm-sdm/v1/imsi-001010000000001/am-data" {
		t.Errorf("unexpected prefixed path: %q", lastPath)
	}

	callsBefore := calls.Load()
	adversarial := []string{
		"001010000000001/../../../internal/marker-am?probe=1#",
		"imsi-001010000000001/../../../internal/marker-am?probe=1#",
		"001010000000001?probe=1",
		"001010000000001#frag",
		"001010000000001..2",
		"001010000000001 ",
		"not-digits",
	}
	for _, bad := range adversarial {
		_, err := c.GetSubscriberData(context.Background(), bad)
		if !errors.Is(err, subid.ErrInvalidSubscriberID) {
			t.Errorf("GetSubscriberData(%q) expected ErrInvalidSubscriberID, got %v", bad, err)
		}
	}
	if calls.Load() != callsBefore {
		t.Errorf("expected 0 outbound HTTP requests for malformed IMSIs, got %d", calls.Load()-callsBefore)
	}
}

func TestHTTP2ClientAuthenticationInformationValidation(t *testing.T) {
	var calls atomic.Int32
	var lastPath string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		lastPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	c := NewHTTP2(ts.URL)

	vecs, err := c.AuthenticationInformation(context.Background(), "001010000000001", "5g:mnc001.mcc001", 1)
	if err != nil {
		t.Fatalf("AuthenticationInformation valid IMSI: %v", err)
	}
	if len(vecs) != 1 {
		t.Fatalf("expected 1 vector, got %d", len(vecs))
	}
	if lastPath != "/nudm-ueau/v1/imsi-001010000000001/security-information/generate-auth-data" {
		t.Errorf("unexpected path: %q", lastPath)
	}

	if _, err := c.AuthenticationInformation(context.Background(), "imsi-001010000000001", "5g:mnc001.mcc001", 1); err != nil {
		t.Fatalf("AuthenticationInformation prefixed IMSI: %v", err)
	}
	if lastPath != "/nudm-ueau/v1/imsi-001010000000001/security-information/generate-auth-data" {
		t.Errorf("unexpected prefixed path: %q", lastPath)
	}

	callsBefore := calls.Load()
	adversarial := []string{
		"001010000000001/../../../internal/marker-auth?probe=1#",
		"imsi-001010000000001/../../../internal/marker-auth?probe=1#",
		"001010000000001?probe=1",
		"001010000000001#frag",
		"001010000000001 ",
		"abcde",
	}
	for _, bad := range adversarial {
		_, err := c.AuthenticationInformation(context.Background(), bad, "5g:mnc001.mcc001", 1)
		if !errors.Is(err, subid.ErrInvalidSubscriberID) {
			t.Errorf("AuthenticationInformation(%q) expected ErrInvalidSubscriberID, got %v", bad, err)
		}
	}
	if calls.Load() != callsBefore {
		t.Errorf("expected 0 outbound HTTP requests for malformed IMSIs, got %d", calls.Load()-callsBefore)
	}
}

func TestLocalAuthVectorsClamped(t *testing.T) {
	store := hss.NewStore()
	store.Seed(hss.Subscriber{IMSI: "001010000000001"})
	c := NewLocal(store)

	tests := []struct {
		name       string
		numVectors int
		wantLen    int
	}{
		{name: "zero clamped to 1", numVectors: 0, wantLen: 1},
		{name: "negative clamped to 1", numVectors: -5, wantLen: 1},
		{name: "at max allowed", numVectors: MaxAuthVectors, wantLen: MaxAuthVectors},
		{name: "above max clamped", numVectors: 10000, wantLen: MaxAuthVectors},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			vecs, err := c.AuthenticationInformation(context.Background(), "001010000000001", "5g:mnc001.mcc001", tc.numVectors)
			if err != nil {
				t.Fatalf("AuthenticationInformation(%d): %v", tc.numVectors, err)
			}
			if len(vecs) != tc.wantLen {
				t.Fatalf("AuthenticationInformation(%d): got %d vectors, want %d", tc.numVectors, len(vecs), tc.wantLen)
			}
		})
	}
}

func TestBridgeFallbackClampsAuthVectors(t *testing.T) {
	store := hss.NewStore()
	store.Seed(hss.Subscriber{IMSI: "001010000000001"})
	b := NewBridge(failingClient{}, NewLocal(store))

	vecs, err := b.AuthenticationInformation(context.Background(), "001010000000001", "5g:mnc001.mcc001", 10000)
	if err != nil {
		t.Fatalf("AuthenticationInformation: %v", err)
	}
	if len(vecs) != MaxAuthVectors {
		t.Fatalf("got %d vectors, want %d", len(vecs), MaxAuthVectors)
	}
	if vecs[0].Source != "local-fallback" {
		t.Errorf("source: got %q, want %q", vecs[0].Source, "local-fallback")
	}
}

func TestHTTP2ClientTransportPoolDefaultsAndOverride(t *testing.T) {
	c := NewHTTP2("https://udm.example.invalid")
	tr, ok := c.hc.Transport.(*http.Transport)
	if !ok || tr == nil {
		t.Fatalf("expected cloned *http.Transport, got %T", c.hc.Transport)
	}
	if tr == http.DefaultTransport {
		t.Fatal("expected cloned transport, got shared http.DefaultTransport")
	}
	if tr.MaxIdleConns != defaultHTTP2MaxIdleConns {
		t.Errorf("MaxIdleConns = %d, want %d", tr.MaxIdleConns, defaultHTTP2MaxIdleConns)
	}
	if tr.MaxIdleConnsPerHost != defaultHTTP2MaxIdleConnsPerHost {
		t.Errorf("MaxIdleConnsPerHost = %d, want %d", tr.MaxIdleConnsPerHost, defaultHTTP2MaxIdleConnsPerHost)
	}
	if tr.IdleConnTimeout != defaultHTTP2IdleConnTimeout {
		t.Errorf("IdleConnTimeout = %v, want %v", tr.IdleConnTimeout, defaultHTTP2IdleConnTimeout)
	}
	if !tr.ForceAttemptHTTP2 {
		t.Error("expected ForceAttemptHTTP2 = true")
	}

	custom := NewHTTP2("https://udm.example.invalid", WithHTTP2TransportConfig(HTTP2TransportConfig{
		MaxIdleConns:        256,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     45 * time.Second,
	}))
	trCustom := custom.hc.Transport.(*http.Transport)
	if trCustom.MaxIdleConns != 256 || trCustom.MaxIdleConnsPerHost != 32 || trCustom.IdleConnTimeout != 45*time.Second {
		t.Errorf("unexpected custom transport pool config: %+v", trCustom)
	}
}

func TestHTTP2ClientConcurrentNoTimeoutRaceAndKeepAliveReuse(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/nudm-sdm/v1/imsi-001010000000001/am-data":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"nssai": map[string]any{
					"defaultSliceList": []map[string]any{
						{"snssai": map[string]string{"sst": "1", "sd": "010203"}},
					},
				},
			})
		case "/nudm-ueau/v1/imsi-001010000000001/security-information/generate-auth-data":
			_, _ = w.Write([]byte(`{"authVectors":[{"rand":"r1"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		}
	}))
	defer ts.Close()

	c := NewHTTP2(ts.URL, WithHTTP2Timeout(2*time.Second))
	if c.hc.Timeout != 0 {
		t.Fatalf("expected hc.Timeout to remain 0 (timeout managed via context), got %v", c.hc.Timeout)
	}

	var reused atomic.Int32
	traceCtx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Reused {
				reused.Add(1)
			}
		},
	})

	const workers = 12
	const iters = 10
	var wg sync.WaitGroup
	errCh := make(chan error, workers*iters*2)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				if _, err := c.GetSubscriberData(traceCtx, "001010000000001"); err != nil {
					errCh <- err
				}
				if _, err := c.AuthenticationInformation(traceCtx, "001010000000001", "5g:mnc001.mcc001", 1); err != nil {
					errCh <- err
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent request failed: %v", err)
	}
	if c.hc.Timeout != 0 {
		t.Errorf("hc.Timeout was mutated to %v; must remain immutable", c.hc.Timeout)
	}
	if reused.Load() == 0 {
		t.Error("expected keep-alive connection reuse across drained responses, got 0 reused connections")
	}
}

func TestHTTP2ClientContextTimeoutAppliedToBothEndpoints(t *testing.T) {
	block := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	defer func() {
		close(block)
		ts.Close()
	}()

	c := NewHTTP2(ts.URL, WithHTTP2Timeout(40*time.Millisecond))

	if _, err := c.GetSubscriberData(context.Background(), "001010000000001"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("GetSubscriberData timeout: got %v, want ErrUnavailable", err)
	}
	if _, err := c.AuthenticationInformation(context.Background(), "001010000000001", "5g:mnc001.mcc001", 1); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("AuthenticationInformation timeout: got %v, want ErrUnavailable", err)
	}
	if c.hc.Timeout != 0 {
		t.Errorf("hc.Timeout mutated to %v", c.hc.Timeout)
	}
}

type trackingBody struct {
	r      *bytes.Reader
	readN  int
	closed bool
}

func (b *trackingBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.readN += n
	return n, err
}

func (b *trackingBody) Close() error {
	b.closed = true
	return nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHTTP2ClientDrainsAndLimitsResponseBody(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		payload  []byte
		wantRead int
		callAuth bool
	}{
		{
			name:     "404 error body drained",
			status:   http.StatusNotFound,
			payload:  bytes.Repeat([]byte("e"), 512),
			wantRead: 512,
		},
		{
			name:     "500 large error body capped at 4096 bytes",
			status:   http.StatusInternalServerError,
			payload:  bytes.Repeat([]byte("x"), 10000),
			wantRead: http2MaxDrainBytes,
		},
		{
			name:     "auth 200 body drained",
			status:   http.StatusOK,
			payload:  bytes.Repeat([]byte("a"), 256),
			wantRead: 256,
			callAuth: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tb := &trackingBody{r: bytes.NewReader(tc.payload)}
			hc := &http.Client{
				Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: tc.status,
						Body:       tb,
						Header:     make(http.Header),
					}, nil
				}),
			}
			c := NewHTTP2("https://udm.example.invalid", WithHTTP2Client(hc))
			if tc.callAuth {
				if _, err := c.AuthenticationInformation(context.Background(), "001010000000001", "5g:mnc001.mcc001", 1); err != nil {
					t.Fatalf("AuthenticationInformation: %v", err)
				}
			} else {
				_, _ = c.GetSubscriberData(context.Background(), "001010000000001")
			}
			if !tb.closed {
				t.Error("expected response body to be closed")
			}
			if tb.readN != tc.wantRead {
				t.Errorf("drained bytes = %d, want %d", tb.readN, tc.wantRead)
			}
			// Verify unread bytes remain if payload exceeded drain cap.
			if len(tc.payload) > http2MaxDrainBytes {
				if rem := tb.r.Len(); rem != len(tc.payload)-http2MaxDrainBytes {
					t.Errorf("remaining unread bytes = %d, want %d", rem, len(tc.payload)-http2MaxDrainBytes)
				}
			} else if _, err := tb.r.ReadByte(); !errors.Is(err, io.EOF) {
				t.Errorf("expected body to be fully drained to EOF, got err=%v", err)
			}
		})
	}
}
