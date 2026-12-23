package udm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"arkhe-lcs/internal/hss"
	"arkhe-lcs/internal/subid"
	"arkhe-lcs/pkg/diameter"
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

	t.Run("cloned transport configuration", func(t *testing.T) {
		tr, ok := c.hc.Transport.(*http.Transport)
		if !ok || tr == nil {
			t.Fatalf("expected *http.Transport, got %T", c.hc.Transport)
		}
		if tr == http.DefaultTransport {
			t.Fatal("expected cloned *http.Transport, got shared http.DefaultTransport")
		}
		if tr.MaxIdleConns != defaultHTTP2MaxIdleConns || tr.MaxIdleConnsPerHost != defaultHTTP2MaxIdleConnsPerHost || tr.IdleConnTimeout != defaultHTTP2IdleConnTimeout || !tr.ForceAttemptHTTP2 {
			t.Errorf("unexpected transport pool config: MaxIdleConns=%d MaxIdleConnsPerHost=%d IdleConnTimeout=%v ForceAttemptHTTP2=%v",
				tr.MaxIdleConns, tr.MaxIdleConnsPerHost, tr.IdleConnTimeout, tr.ForceAttemptHTTP2)
		}
	})

	t.Run("concurrent calls without hc.Timeout race", func(t *testing.T) {
		cts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"nssai": map[string]any{
					"defaultSliceList": []map[string]any{
						{"snssai": map[string]string{"sst": "1", "sd": "010203"}},
					},
				},
			})
		}))
		defer cts.Close()

		sharedHC := &http.Client{Transport: newHTTP2Transport(HTTP2TransportConfig{}), Timeout: 3 * time.Second}
		cc := NewHTTP2(cts.URL, WithHTTP2Client(sharedHC), WithHTTP2Timeout(2*time.Second))

		const workers = 16
		var wg sync.WaitGroup
		errCh := make(chan error, workers)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sd, err := cc.GetSubscriberData(context.Background(), "001010000000001")
				if err != nil {
					errCh <- err
					return
				}
				if sd.IMSI != "001010000000001" || sd.Slice.SST != "1" {
					errCh <- errors.New("unexpected subscriber data in concurrent call")
				}
			}()
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("concurrent GetSubscriberData: %v", err)
		}
		if sharedHC.Timeout != 3*time.Second {
			t.Errorf("shared http.Client.Timeout mutated: got %v, want %v", sharedHC.Timeout, 3*time.Second)
		}
	})

	t.Run("enforces timeout via context without mutating client", func(t *testing.T) {
		slowTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer slowTS.Close()

		sharedHC := &http.Client{Transport: newHTTP2Transport(HTTP2TransportConfig{})}
		sc := NewHTTP2(slowTS.URL, WithHTTP2Client(sharedHC), WithHTTP2Timeout(50*time.Millisecond))
		_, err := sc.GetSubscriberData(context.Background(), "001010000000001")
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expected ErrUnavailable on timeout, got %v", err)
		}
		if sharedHC.Timeout != 0 {
			t.Errorf("expected shared http.Client.Timeout to remain 0, got %v", sharedHC.Timeout)
		}
	})

	t.Run("drains error body for keep-alive reuse", func(t *testing.T) {
		var reqNum atomic.Int32
		drainTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if reqNum.Add(1) == 1 {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(strings.Repeat("e", 512)))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"nssai": map[string]any{
					"defaultSliceList": []map[string]any{
						{"snssai": map[string]string{"sst": "1", "sd": "010203"}},
					},
				},
			})
		}))
		defer drainTS.Close()

		dc := NewHTTP2(drainTS.URL)
		if _, err := dc.GetSubscriberData(context.Background(), "001010000000001"); err == nil {
			t.Fatal("expected error on HTTP 500")
		}

		var reused atomic.Bool
		traceCtx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) {
				reused.Store(info.Reused)
			},
		})
		if _, err := dc.GetSubscriberData(traceCtx, "001010000000001"); err != nil {
			t.Fatalf("second GetSubscriberData: %v", err)
		}
		if !reused.Load() {
			t.Error("expected keep-alive connection reuse after draining error response body")
		}
	})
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

	t.Run("concurrent calls without race", func(t *testing.T) {
		cts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"authVectors":[]}`))
		}))
		defer cts.Close()

		sharedHC := &http.Client{Transport: newHTTP2Transport(HTTP2TransportConfig{}), Timeout: 3 * time.Second}
		cc := NewHTTP2(cts.URL, WithHTTP2Client(sharedHC), WithHTTP2Timeout(2*time.Second))

		const workers = 16
		var wg sync.WaitGroup
		errCh := make(chan error, workers)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				vecs, err := cc.AuthenticationInformation(context.Background(), "001010000000001", "5g:mnc001.mcc001", 1)
				if err != nil {
					errCh <- err
					return
				}
				if len(vecs) != 1 {
					errCh <- errors.New("unexpected vector count in concurrent call")
				}
			}()
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("concurrent AuthenticationInformation: %v", err)
		}
		if sharedHC.Timeout != 3*time.Second {
			t.Errorf("shared http.Client.Timeout mutated: got %v, want %v", sharedHC.Timeout, 3*time.Second)
		}
	})

	t.Run("enforces timeout via context without mutating client", func(t *testing.T) {
		slowTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer slowTS.Close()

		sharedHC := &http.Client{Transport: newHTTP2Transport(HTTP2TransportConfig{})}
		sc := NewHTTP2(slowTS.URL, WithHTTP2Client(sharedHC), WithHTTP2Timeout(50*time.Millisecond))
		_, err := sc.AuthenticationInformation(context.Background(), "001010000000001", "5g:mnc001.mcc001", 1)
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expected ErrUnavailable on timeout, got %v", err)
		}
		if sharedHC.Timeout != 0 {
			t.Errorf("expected shared http.Client.Timeout to remain 0, got %v", sharedHC.Timeout)
		}
	})

	t.Run("drains unread and error bodies for keep-alive reuse", func(t *testing.T) {
		var reqNum atomic.Int32
		drainTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch reqNum.Add(1) {
			case 1:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(strings.Repeat("a", 512)))
			case 2:
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte(strings.Repeat("b", 512)))
			default:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(strings.Repeat("c", 64)))
			}
		}))
		defer drainTS.Close()

		dc := NewHTTP2(drainTS.URL)
		if _, err := dc.AuthenticationInformation(context.Background(), "001010000000001", "5g:mnc001.mcc001", 1); err != nil {
			t.Fatalf("first AuthenticationInformation: %v", err)
		}

		var reusedAfterOK atomic.Bool
		ctx2 := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) {
				reusedAfterOK.Store(info.Reused)
			},
		})
		if _, err := dc.AuthenticationInformation(ctx2, "001010000000001", "5g:mnc001.mcc001", 1); err == nil {
			t.Fatal("expected error on HTTP 502")
		}
		if !reusedAfterOK.Load() {
			t.Error("expected keep-alive connection reuse after draining unread 200 OK body")
		}

		var reusedAfterErr atomic.Bool
		ctx3 := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) {
				reusedAfterErr.Store(info.Reused)
			},
		})
		if _, err := dc.AuthenticationInformation(ctx3, "001010000000001", "5g:mnc001.mcc001", 1); err != nil {
			t.Fatalf("third AuthenticationInformation: %v", err)
		}
		if !reusedAfterErr.Load() {
			t.Error("expected keep-alive connection reuse after draining 502 error body")
		}
	})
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

func TestDiameterClientConcurrentGetSubscriberDataMatchesResponsesAndHonorsCtx(t *testing.T) {
	const workers = 16
	const silentIMSI = "001010000000999"
	const probeIMSI = "001010000000777"

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()

	buildULA := func(req *diameter.Message, imsi string) *diameter.Message {
		return &diameter.Message{
			Header: diameter.Header{
				Flags:         diameter.FlagProxiable,
				CommandCode:   diameter.CmdUpdateLocation,
				ApplicationID: diameter.AppS6a,
				HopByHop:      req.Header.HopByHop,
				EndToEnd:      req.Header.EndToEnd,
			},
			AVPs: []diameter.AVP{
				diameter.NewUint32AVP(diameter.AVPResultCode, 2001),
				diameter.NewAVP(diameter.AVPOriginHost, "mock-hss.arkhe"),
				diameter.NewAVP(diameter.AVPOriginRealm, "arkhe"),
				diameter.NewAVP(1401, "5511"+imsi),
			},
		}
	}

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		parser := diameter.NewFrameParser()
		var batch []*diameter.Message
		batchFlushed := false

		for {
			msgs, err := parser.Read(conn)
			if err != nil {
				return
			}
			for _, m := range msgs {
				switch {
				case m.Header.CommandCode == diameter.CmdCapabilitiesExchange && m.Header.IsRequest():
					cea, encErr := diameter.NewCEA(m, 2001, "mock-hss.arkhe", "arkhe").Encode()
					if encErr == nil {
						_, _ = conn.Write(cea)
					}
				case m.Header.CommandCode == diameter.CmdUpdateLocation && m.Header.IsRequest():
					imsi := m.GetString(diameter.AVPUserIdentity)
					if imsi == silentIMSI {
						// Intentionally withhold response to verify ctx timeout/cancellation.
						continue
					}
					if !batchFlushed {
						batch = append(batch, m)
						if len(batch) == workers {
							// Reply out of order (reverse order) to verify HopByHop correlation.
							for i := len(batch) - 1; i >= 0; i-- {
								req := batch[i]
								ulaBytes, encErr := buildULA(req, req.GetString(diameter.AVPUserIdentity)).Encode()
								if encErr == nil {
									_, _ = conn.Write(ulaBytes)
								}
							}
							batchFlushed = true
						}
						continue
					}
					ulaBytes, encErr := buildULA(m, imsi).Encode()
					if encErr == nil {
						_, _ = conn.Write(ulaBytes)
					}
				}
			}
		}
	}()

	client := NewDiameter(ln.Addr().String(), "arkhe-lcs.dra", "arkhe", WithDiameterTimeout(2*time.Second))
	defer func() {
		_ = client.Close()
		<-serverDone
	}()

	// 1. Concurrent out-of-order ULR/ULA correlation under -race.
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			imsi := fmt.Sprintf("001010000000%03d", idx+1)
			wantMSISDN := "5511" + imsi
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			sd, err := client.GetSubscriberData(ctx, imsi)
			if err != nil {
				errCh <- fmt.Errorf("worker %d (%s): %w", idx, imsi, err)
				return
			}
			if sd.IMSI != imsi || sd.MSISDN != wantMSISDN || sd.Source != "udm-diameter" {
				errCh <- fmt.Errorf("worker %d mismatch: got %+v, want IMSI=%s MSISDN=%s", idx, sd, imsi, wantMSISDN)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent GetSubscriberData failed: %v", err)
	}

	// 2. Context deadline honored when peer withholds ULA.
	dlCtx, dlCancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer dlCancel()
	start := time.Now()
	_, err = client.GetSubscriberData(dlCtx, silentIMSI)
	if !errors.Is(err, ErrUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline ctx: got %v, want ErrUnavailable + DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("deadline ctx took too long: %v", elapsed)
	}

	// 3. Explicit context cancellation honored promptly.
	cancelCtx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancel()
	}()
	start = time.Now()
	_, err = client.GetSubscriberData(cancelCtx, silentIMSI)
	if !errors.Is(err, ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx: got %v, want ErrUnavailable + Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("canceled ctx took too long: %v", elapsed)
	}

	// 4. Connection remains healthy after timed-out/canceled requests and pending map is clean.
	probeCtx, probeCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer probeCancel()
	sd, err := client.GetSubscriberData(probeCtx, probeIMSI)
	if err != nil {
		t.Fatalf("post-cancel probe GetSubscriberData: %v", err)
	}
	if sd.MSISDN != "5511"+probeIMSI {
		t.Fatalf("post-cancel probe MSISDN: got %q, want %q", sd.MSISDN, "5511"+probeIMSI)
	}

	client.mu.Lock()
	pendingLen := len(client.pending)
	client.mu.Unlock()
	if pendingLen != 0 {
		t.Fatalf("expected 0 pending requests after completion, got %d", pendingLen)
	}
}

func startMockDiameterPeer(t *testing.T, stallULR bool) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				parser := diameter.NewFrameParser()
				for {
					msgs, err := parser.Read(c)
					if err != nil {
						return
					}
					for _, m := range msgs {
						switch {
						case m.Header.CommandCode == diameter.CmdCapabilitiesExchange && m.Header.IsRequest():
							cea := diameter.NewCEA(m, 2001, "mock-hss.arkhe", "arkhe")
							b, err := cea.Encode()
							if err != nil {
								return
							}
							if _, err := c.Write(b); err != nil {
								return
							}
						case m.Header.CommandCode == diameter.CmdUpdateLocation && m.Header.IsRequest():
							if stallULR {
								select {
								case <-stop:
									return
								case <-time.After(5 * time.Second):
									return
								}
							}
							imsi := m.GetString(diameter.AVPUserIdentity)
							ula := &diameter.Message{
								Header: diameter.Header{
									Flags:         diameter.FlagProxiable,
									CommandCode:   diameter.CmdUpdateLocation,
									ApplicationID: diameter.AppS6a,
									HopByHop:      m.Header.HopByHop,
									EndToEnd:      m.Header.EndToEnd,
								},
								AVPs: []diameter.AVP{
									diameter.NewAVP(diameter.AVPResultCode, "2001"),
									diameter.NewAVP(diameter.AVPOriginHost, "mock-hss.arkhe"),
									diameter.NewAVP(diameter.AVPOriginRealm, "arkhe"),
									diameter.NewAVP(1401, "msisdn-"+imsi),
								},
							}
							b, err := ula.Encode()
							if err != nil {
								return
							}
							if _, err := c.Write(b); err != nil {
								return
							}
						}
					}
				}
			}(conn)
		}
	}()

	cleanup := func() {
		close(stop)
		_ = ln.Close()
		wg.Wait()
	}
	return ln.Addr().String(), cleanup
}

func TestDiameterClientConcurrentGetSubscriberDataNoRaceAndHonorsCtx(t *testing.T) {
	t.Run("concurrent requests multiplexed without race or response stealing", func(t *testing.T) {
		addr, cleanup := startMockDiameterPeer(t, false)
		defer cleanup()

		client := NewDiameter(addr, "arkhe-lcs.dra", "arkhe")
		defer client.Close()

		const workers = 12
		const iters = 6
		var wg sync.WaitGroup
		errCh := make(chan error, workers*iters)

		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(worker int) {
				defer wg.Done()
				for i := 0; i < iters; i++ {
					imsi := fmt.Sprintf("0010100000%05d", worker*100+i)
					ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					sd, err := client.GetSubscriberData(ctx, imsi)
					cancel()
					if err != nil {
						errCh <- fmt.Errorf("worker %d iter %d: %w", worker, i, err)
						return
					}
					wantMSISDN := "msisdn-" + imsi
					if sd.MSISDN != wantMSISDN {
						errCh <- fmt.Errorf("worker %d iter %d: got MSISDN %q, want %q", worker, i, sd.MSISDN, wantMSISDN)
						return
					}
				}
			}(w)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("concurrent GetSubscriberData failed: %v", err)
		}
	})

	t.Run("honors ctx deadline and cancellation on stalling peer", func(t *testing.T) {
		addr, cleanup := startMockDiameterPeer(t, true)
		defer cleanup()

		client := NewDiameter(addr, "arkhe-lcs.dra", "arkhe")
		defer client.Close()

		// Deadline expiration must unblock promptly instead of waiting 10s.
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := client.GetSubscriberData(ctx, "001010000000001")
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expected ErrUnavailable + DeadlineExceeded, got %v", err)
		}
		if elapsed > time.Second {
			t.Fatalf("GetSubscriberData did not honor ctx.Deadline(): took %v", elapsed)
		}

		// Already-canceled context must fail immediately.
		canceledCtx, cancelNow := context.WithCancel(context.Background())
		cancelNow()
		start = time.Now()
		_, err = client.GetSubscriberData(canceledCtx, "001010000000002")
		if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("expected ErrUnavailable + Canceled, got %v", err)
		}
		if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
			t.Fatalf("canceled context took too long: %v", elapsed)
		}
	})
}
