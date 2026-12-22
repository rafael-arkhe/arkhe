package udm

import (
	"context"
	"encoding/json"
	"errors"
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
		if tr.MaxIdleConns != http2MaxIdleConns || tr.MaxIdleConnsPerHost != http2MaxIdleConnsPerHost || tr.IdleConnTimeout != http2IdleConnTimeout || !tr.ForceAttemptHTTP2 {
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

		sharedHC := &http.Client{Transport: newHTTP2Transport(), Timeout: 3 * time.Second}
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

		sharedHC := &http.Client{Transport: newHTTP2Transport()}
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

		sharedHC := &http.Client{Transport: newHTTP2Transport(), Timeout: 3 * time.Second}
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

		sharedHC := &http.Client{Transport: newHTTP2Transport()}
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
