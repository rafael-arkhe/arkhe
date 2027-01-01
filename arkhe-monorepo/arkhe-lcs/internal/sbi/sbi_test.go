package sbi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"arkhe-lcs/internal/subid"
)

func TestNrfTokenCached(t *testing.T) {
	var calls int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodPost {
			t.Errorf("method: %v", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("content-type: %v", ct)
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["grant_type"] != "client_credentials" {
			t.Errorf("grant_type: %v", body["grant_type"])
		}
		if body["scope"] != "nudm-sdm" {
			t.Errorf("scope: %v", body["scope"])
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok-abc",
			"expires_in":   3600,
		})
	}))
	defer ts.Close()

	c := NewNrfClient(ts.URL, "nf-1", "gmlc", "secret")
	tok1, err := c.GetToken(context.Background(), "nudm-sdm")
	if err != nil {
		t.Fatalf("GetToken: %v", err)
	}
	if tok1 != "tok-abc" {
		t.Errorf("token: %v", tok1)
	}
	// Second call must be served from cache.
	tok2, err := c.GetToken(context.Background(), "nudm-sdm")
	if err != nil {
		t.Fatalf("GetToken cached: %v", err)
	}
	if tok2 != tok1 {
		t.Errorf("cached token mismatch")
	}
	if calls != 1 {
		t.Errorf("expected 1 token call, got %d", calls)
	}
}

func TestUdmDeconcealSUCI(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "deconceal-suci") {
			t.Errorf("path: %v", r.URL.Path)
		}
		if r.Method != http.MethodPost {
			t.Errorf("method: %v", r.Method)
		}
		if r.Body == nil {
			t.Errorf("expected non-nil (NoBody) body")
		}
		// N5: body must be empty.
		var buf [16]byte
		n, _ := r.Body.Read(buf[:])
		if n != 0 {
			t.Errorf("N5: expected NoBody, read %d bytes", n)
		}
		w.Header().Set("3gpp-Sbi-Supi", "imsi-001010000000001")
		_, _ = w.Write([]byte("{}"))
	}))
	defer ts.Close()

	// NRF stub.
	nrf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "t", "expires_in": 3600})
	}))
	defer nrf.Close()

	c := NewNudmSDMClient(ts.URL, NewNrfClient(nrf.URL, "nf-1", "gmlc", ""))
	supi, err := c.DeconcealSUCI(context.Background(), "suci-0-310-150-0-0-1234567890")
	if err != nil {
		t.Fatalf("DeconcealSUCI: %v", err)
	}
	if supi != "imsi-001010000000001" {
		t.Errorf("supi: %v", supi)
	}
}

func TestUdmGetAMDataPathEscape(t *testing.T) {
	var udmCalls atomic.Int32
	var lastPath string
	var lastPlmnQuery string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		udmCalls.Add(1)
		lastPath = r.URL.Path
		lastPlmnQuery = r.URL.Query().Get("plmn-id")
		if r.URL.Query().Get("probe") != "" {
			t.Errorf("unexpected injected query param probe=%q", r.URL.Query().Get("probe"))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"gpsis": []string{"msisdn-5511999990001"},
			"nssai": []map[string]any{{"sst": 1, "sd": "010203"}},
		})
	}))
	defer ts.Close()
	nrf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "t", "expires_in": 3600})
	}))
	defer nrf.Close()

	c := NewNudmSDMClient(ts.URL, NewNrfClient(nrf.URL, "nf-1", "gmlc", ""))

	// Valid bare numeric IMSI with plmn-id query parameter.
	am, err := c.GetAMData(context.Background(), "001010000000001", &PlmnId{Mcc: "310", Mnc: "150"})
	if err != nil {
		t.Fatalf("GetAMData bare IMSI: %v", err)
	}
	if am == nil || len(am.Gpsis) != 1 {
		t.Fatalf("amData: %+v", am)
	}
	if lastPath != "/nudm-sdm/v2/imsi-001010000000001/am-data" {
		t.Errorf("unexpected path: %q", lastPath)
	}
	if lastPlmnQuery == "" {
		t.Errorf("expected plmn-id query parameter to be preserved")
	}

	// Valid imsi- prefixed SUPI.
	if _, err := c.GetAMData(context.Background(), "imsi-001010000000001", nil); err != nil {
		t.Fatalf("GetAMData prefixed SUPI: %v", err)
	}
	if lastPath != "/nudm-sdm/v2/imsi-001010000000001/am-data" {
		t.Errorf("unexpected prefixed path: %q", lastPath)
	}

	// Valid NAI SUPI.
	if _, err := c.GetAMData(context.Background(), "nai-ue1@3gppnetwork.org", nil); err != nil {
		t.Fatalf("GetAMData NAI SUPI: %v", err)
	}
	if lastPath != "/nudm-sdm/v2/nai-ue1@3gppnetwork.org/am-data" {
		t.Errorf("unexpected NAI path: %q", lastPath)
	}

	// Adversarial path traversal, query injection, and fragment injection markers must be rejected before any outbound request.
	callsBefore := udmCalls.Load()
	adversarial := []string{
		"imsi-001010000000001/../../../internal/marker-am?probe=1#",
		"001010000000001/../../../internal/marker-am?probe=1#",
		"imsi-001010000000001?probe=1",
		"imsi-001010000000001#frag",
		"imsi-001010000000001..extra",
		"imsi-001010000000001 ",
		"imsi-abc",
		"nai-user/../../internal@3gppnetwork.org",
	}
	for _, markerSupi := range adversarial {
		_, err := c.GetAMData(context.Background(), markerSupi, nil)
		if err == nil {
			t.Errorf("GetAMData(%q) expected error, got nil", markerSupi)
		}
		if !errors.Is(err, subid.ErrInvalidSubscriberID) {
			t.Errorf("GetAMData(%q) expected ErrInvalidSubscriberID, got %v", markerSupi, err)
		}
	}
	if udmCalls.Load() != callsBefore {
		t.Errorf("expected 0 outbound UDM requests for malformed SUPIs, got %d", udmCalls.Load()-callsBefore)
	}
}

func TestUdmGetAMDataNonOKStatus(t *testing.T) {
	nrf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "t", "expires_in": 3600})
	}))
	defer nrf.Close()

	cases := []struct {
		name   string
		status int
		body   string
	}{
		{
			name:   "403 Forbidden ProblemDetails",
			status: http.StatusForbidden,
			body:   `{"title":"FORBIDDEN","status":403,"cause":"SUBSCRIPTION_DENIED"}`,
		},
		{
			name:   "404 Not Found ProblemDetails",
			status: http.StatusNotFound,
			body:   `{"title":"USER_NOT_FOUND","status":404,"cause":"USER_NOT_FOUND"}`,
		},
		{
			name:   "500 Internal Server Error ProblemDetails",
			status: http.StatusInternalServerError,
			body:   `{"title":"SYSTEM_FAILURE","status":500,"cause":"SYSTEM_FAILURE"}`,
		},
		{
			name:   "204 No Content",
			status: http.StatusNoContent,
			body:   "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.body != "" {
					w.Header().Set("Content-Type", "application/problem+json")
				}
				w.WriteHeader(tc.status)
				if tc.body != "" {
					_, _ = w.Write([]byte(tc.body))
				}
			}))
			defer ts.Close()

			c := NewNudmSDMClient(ts.URL, NewNrfClient(nrf.URL, "nf-1", "gmlc", ""))
			am, err := c.GetAMData(context.Background(), "imsi-999999999999999", nil)
			if err == nil {
				t.Fatalf("expected error for HTTP %d, got nil (amData=%+v)", tc.status, am)
			}
			if am != nil {
				t.Fatalf("expected nil amData for HTTP %d, got %+v", tc.status, am)
			}
		})
	}
}

func TestAmfProvidePositioningInfo(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method: %v", r.Method)
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		// F4: reqLocType mandatory.
		if body["reqLocType"] != "CURRENT_LOCATION" {
			t.Errorf("F4: missing reqLocType, got %v", body)
		}
		if !strings.Contains(r.URL.Path, "provide-pos-info") {
			t.Errorf("path: %v", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"locationInfo": map[string]any{
				"cellId":            "460-00-1234",
				"tac":               "1a2b",
				"plmnId":            map[string]string{"mcc": "310", "mnc": "150"},
				"ageOfLocationInfo": 12,
			},
		})
	}))
	defer ts.Close()
	nrf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "t", "expires_in": 3600})
	}))
	defer nrf.Close()

	c := NewNamfLocationClient(ts.URL, NewNrfClient(nrf.URL, "nf-1", "gmlc", ""))
	loc, err := c.ProvidePositioningInfo(context.Background(), "imsi-001010000000001")
	if err != nil {
		t.Fatalf("ProvidePositioningInfo: %v", err)
	}
	if loc.LocationInfo.CellId != "460-00-1234" {
		t.Errorf("cellId: %v", loc.LocationInfo.CellId)
	}
}

func resetTLSState(t *testing.T) {
	t.Helper()
	prevConf := tlsConf
	prevErr := tlsErr
	tlsOnce = sync.Once{}
	tlsConf = nil
	tlsErr = nil
	t.Cleanup(func() {
		tlsOnce = sync.Once{}
		tlsConf = prevConf
		tlsErr = prevErr
		if prevConf != nil || prevErr != nil {
			tlsOnce.Do(func() {})
		}
	})
}

func writeTestMTLSFiles(t *testing.T) (certPath, keyPath, caPath string) {
	t.Helper()
	dir := t.TempDir()
	now := time.Now()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test-5G-CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPath = filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatalf("write CA cert: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "gmlc.5gcore.local"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}

	certPath = filepath.Join(dir, "gmlc.crt")
	keyPath = filepath.Join(dir, "gmlc.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0o600); err != nil {
		t.Fatalf("write leaf cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER}), 0o600); err != nil {
		t.Fatalf("write leaf key: %v", err)
	}
	return certPath, keyPath, caPath
}

func TestServerTLSConfigFailsClosedWhenUninitialized(t *testing.T) {
	resetTLSState(t)

	cfg, err := ServerTLSConfig()
	if err == nil {
		t.Fatalf("expected error before InitMTLS, got config: %+v", cfg)
	}
}

func TestServerTLSConfigFailsClosedWithoutRootCAs(t *testing.T) {
	resetTLSState(t)

	certPath, keyPath, _ := writeTestMTLSFiles(t)
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadX509KeyPair: %v", err)
	}
	tlsOnce.Do(func() {
		tlsConf = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
			RootCAs:      nil,
		}
	})

	cfg, err := ServerTLSConfig()
	if err == nil {
		t.Fatalf("expected error when RootCAs is nil, got config: %+v", cfg)
	}
}

func TestServerTLSConfigEnforcesMTLS(t *testing.T) {
	resetTLSState(t)

	certPath, keyPath, caPath := writeTestMTLSFiles(t)
	if err := InitMTLS(certPath, keyPath, caPath); err != nil {
		t.Fatalf("InitMTLS: %v", err)
	}

	cfg, err := ServerTLSConfig()
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	if cfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Errorf("ClientAuth = %v, want %v", cfg.ClientAuth, tls.RequireAndVerifyClientCert)
	}
	if cfg.ClientCAs == nil {
		t.Fatal("ClientCAs must be populated")
	}
	if cfg.ClientCAs != GetTLSConfig().RootCAs {
		t.Error("ClientCAs must match the initialized CA bundle")
	}
	if len(cfg.Certificates) != 1 {
		t.Errorf("len(Certificates) = %d, want 1", len(cfg.Certificates))
	}
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Errorf("MinVersion = %#x, want %#x", cfg.MinVersion, tls.VersionTLS13)
	}
	if len(cfg.CurvePreferences) == 0 || cfg.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Errorf("CurvePreferences = %v, want leading X25519MLKEM768", cfg.CurvePreferences)
	}
	if len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != "h2" {
		t.Errorf("NextProtos = %v, want [h2]", cfg.NextProtos)
	}
}

func TestSBITransportConfig(t *testing.T) {
	tr := newSBITransport()
	if tr.TLSClientConfig != GetTLSConfig() {
		t.Error("expected TLSClientConfig to match GetTLSConfig()")
	}
	if tr.MaxIdleConns != 128 {
		t.Errorf("MaxIdleConns = %d, want 128", tr.MaxIdleConns)
	}
	if tr.MaxIdleConnsPerHost != 64 {
		t.Errorf("MaxIdleConnsPerHost = %d, want 64", tr.MaxIdleConnsPerHost)
	}
	if tr.IdleConnTimeout != 90*time.Second {
		t.Errorf("IdleConnTimeout = %v, want 90s", tr.IdleConnTimeout)
	}
	if !tr.ForceAttemptHTTP2 {
		t.Error("ForceAttemptHTTP2 = false, want true")
	}
}

func TestKeepAliveReuseAfterDrain(t *testing.T) {
	nrf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
	}))
	defer nrf.Close()

	t.Run("UDM DeconcealSUCI early header return reuses keep-alive conn", func(t *testing.T) {
		var newConns atomic.Int32
		ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("3gpp-Sbi-Supi", "imsi-001010000000001")
			w.WriteHeader(http.StatusOK)
			// Unread body when caller returns early via 3gpp-Sbi-Supi header.
			_, _ = w.Write([]byte(strings.Repeat("x", 512)))
		}))
		ts.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				newConns.Add(1)
			}
		}
		ts.Start()
		defer ts.Close()

		c := NewNudmSDMClient(ts.URL, NewNrfClient(nrf.URL, "nf-1", "gmlc", ""))
		for i := 0; i < 5; i++ {
			supi, err := c.DeconcealSUCI(context.Background(), "suci-0-310-150-0-0-1234567890")
			if err != nil {
				t.Fatalf("call %d: DeconcealSUCI: %v", i, err)
			}
			if supi != "imsi-001010000000001" {
				t.Fatalf("call %d: supi = %q", i, supi)
			}
		}
		if got := newConns.Load(); got != 1 {
			t.Errorf("expected 1 keep-alive TCP connection across 5 calls, got %d", got)
		}
	})

	t.Run("UDM GetAMData non-200 status reuses keep-alive conn", func(t *testing.T) {
		var newConns atomic.Int32
		ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"title":"SYSTEM_FAILURE","detail":"` + strings.Repeat("e", 512) + `"}`))
		}))
		ts.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				newConns.Add(1)
			}
		}
		ts.Start()
		defer ts.Close()

		c := NewNudmSDMClient(ts.URL, NewNrfClient(nrf.URL, "nf-1", "gmlc", ""))
		for i := 0; i < 5; i++ {
			if _, err := c.GetAMData(context.Background(), "imsi-001010000000001", nil); err == nil {
				t.Fatalf("call %d: expected error on 500", i)
			}
		}
		if got := newConns.Load(); got != 1 {
			t.Errorf("expected 1 keep-alive TCP connection across 5 error calls, got %d", got)
		}
	})

	t.Run("AMF ProvidePositioningInfo non-200 status reuses keep-alive conn", func(t *testing.T) {
		var newConns atomic.Int32
		ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"title":"UNAVAILABLE","detail":"` + strings.Repeat("a", 512) + `"}`))
		}))
		ts.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				newConns.Add(1)
			}
		}
		ts.Start()
		defer ts.Close()

		c := NewNamfLocationClient(ts.URL, NewNrfClient(nrf.URL, "nf-1", "gmlc", ""))
		for i := 0; i < 5; i++ {
			if _, err := c.ProvidePositioningInfo(context.Background(), "imsi-001010000000001"); err == nil {
				t.Fatalf("call %d: expected error on 503", i)
			}
		}
		if got := newConns.Load(); got != 1 {
			t.Errorf("expected 1 keep-alive TCP connection across 5 error calls, got %d", got)
		}
	})

	t.Run("NRF non-200 status reuses keep-alive conn", func(t *testing.T) {
		var newConns atomic.Int32
		ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(strings.Repeat("n", 512)))
		}))
		ts.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				newConns.Add(1)
			}
		}
		ts.Start()
		defer ts.Close()

		c := NewNrfClient(ts.URL, "nf-1", "gmlc", "secret")
		for i := 0; i < 5; i++ {
			if _, err := c.GetToken(context.Background(), "nudm-sdm"); err == nil {
				t.Fatalf("call %d: expected error on 502", i)
			}
		}
		if got := newConns.Load(); got != 1 {
			t.Errorf("expected 1 keep-alive TCP connection across 5 NRF error calls, got %d", got)
		}
	})
}

func TestNrfTokenScopeIsolation(t *testing.T) {
	var mu sync.Mutex
	callsByScope := make(map[string]int)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req authRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode authRequest: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		callsByScope[req.Scope]++
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok-" + req.Scope,
			"expires_in":   3600,
		})
	}))
	defer ts.Close()

	c := NewNrfClient(ts.URL, "nf-1", "gmlc", "secret")
	scopes := []string{"nudm-uecm", "nudm-sdm", "namf-loc"}
	for _, scope := range scopes {
		tok1, err := c.GetToken(context.Background(), scope)
		if err != nil {
			t.Fatalf("GetToken(%q): %v", scope, err)
		}
		want := "tok-" + scope
		if tok1 != want {
			t.Fatalf("GetToken(%q) = %q, want %q", scope, tok1, want)
		}
		tok2, err := c.GetToken(context.Background(), scope)
		if err != nil {
			t.Fatalf("GetToken(%q) cached: %v", scope, err)
		}
		if tok2 != want {
			t.Fatalf("GetToken(%q) cached = %q, want %q", scope, tok2, want)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	for _, scope := range scopes {
		if callsByScope[scope] != 1 {
			t.Errorf("scope %q calls = %d, want 1", scope, callsByScope[scope])
		}
	}
}

func TestNrfConcurrentRefreshNoCrossScopeBlocking(t *testing.T) {
	slowStarted := make(chan struct{})
	releaseSlow := make(chan struct{})
	var slowCalls atomic.Int32
	var fastCalls atomic.Int32

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req authRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch req.Scope {
		case "slow-scope":
			if slowCalls.Add(1) == 1 {
				close(slowStarted)
			}
			select {
			case <-releaseSlow:
			case <-r.Context().Done():
				return
			}
		case "fast-scope":
			fastCalls.Add(1)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok-" + req.Scope,
			"expires_in":   3600,
		})
	}))
	defer ts.Close()

	c := NewNrfClient(ts.URL, "nf-1", "gmlc", "secret")

	// Pre-warm cached-scope before slow-scope starts refreshing.
	if tok, err := c.GetToken(context.Background(), "cached-scope"); err != nil || tok != "tok-cached-scope" {
		t.Fatalf("pre-warm cached-scope: tok=%q err=%v", tok, err)
	}

	// Start multiple concurrent callers for slow-scope to verify singleflight deduplication.
	const slowWaiters = 4
	slowErrs := make(chan error, slowWaiters)
	slowTokens := make(chan string, slowWaiters)
	var wg sync.WaitGroup
	for i := 0; i < slowWaiters; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, err := c.GetToken(context.Background(), "slow-scope")
			slowTokens <- tok
			slowErrs <- err
		}()
	}

	// Wait until the slow-scope refresh is actively in-flight.
	select {
	case <-slowStarted:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for slow-scope request to start")
	}

	// 1. Reading an already cached different scope must not block on slow-scope I/O.
	cachedDone := make(chan struct{})
	go func() {
		defer close(cachedDone)
		tok, err := c.GetToken(context.Background(), "cached-scope")
		if err != nil || tok != "tok-cached-scope" {
			t.Errorf("cached-scope while slow in-flight: tok=%q err=%v", tok, err)
		}
	}()
	select {
	case <-cachedDone:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("cached-scope read blocked while slow-scope was refreshing")
	}

	// 2. Refreshing a different uncached scope must also proceed without blocking.
	fastDone := make(chan struct{})
	go func() {
		defer close(fastDone)
		tok, err := c.GetToken(context.Background(), "fast-scope")
		if err != nil || tok != "tok-fast-scope" {
			t.Errorf("fast-scope while slow in-flight: tok=%q err=%v", tok, err)
		}
	}()
	select {
	case <-fastDone:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("fast-scope refresh blocked while slow-scope was refreshing")
	}

	// 3. A follower on slow-scope with a short timeout must return promptly on ctx cancellation.
	shortCtx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := c.GetToken(shortCtx, "slow-scope")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded for cancelled follower, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Errorf("cancelled follower blocked for %v, expected prompt return", elapsed)
	}

	// Release slow-scope and verify all waiters succeed with a single NRF HTTP call.
	close(releaseSlow)
	wg.Wait()
	close(slowErrs)
	close(slowTokens)

	for err := range slowErrs {
		if err != nil {
			t.Errorf("slow-scope waiter error: %v", err)
		}
	}
	for tok := range slowTokens {
		if tok != "tok-slow-scope" {
			t.Errorf("slow-scope waiter token = %q, want tok-slow-scope", tok)
		}
	}
	if got := slowCalls.Load(); got != 1 {
		t.Errorf("slow-scope NRF calls = %d, want 1 (singleflight)", got)
	}
	if got := fastCalls.Load(); got != 1 {
		t.Errorf("fast-scope NRF calls = %d, want 1", got)
	}
}
