package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"arkhe-lcs/internal/hss"
	"arkhe-lcs/internal/sbi"
)

type testMTLSBundle struct {
	caFile              string
	serverCertFile      string
	serverKeyFile       string
	caPool              *x509.CertPool
	validClientCert     tls.Certificate
	validClientLeaf     *x509.Certificate
	untrustedClientCert tls.Certificate
}

func generateMTLSBundle(t *testing.T) *testMTLSBundle {
	t.Helper()
	dir := t.TempDir()

	now := time.Now()

	// 1. Trusted 5G Core CA.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Arkhe-5G-Core-Test-CA"},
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
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatalf("write CA cert: %v", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		t.Fatal("append CA cert to pool failed")
	}

	// 2. GMLC server certificate signed by trusted CA.
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "gmlc.5gcore.local"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	srvCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	srvKeyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		t.Fatalf("marshal server key: %v", err)
	}
	srvKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER})

	serverCertFile := filepath.Join(dir, "gmlc.crt")
	serverKeyFile := filepath.Join(dir, "gmlc.key")
	if err := os.WriteFile(serverCertFile, srvCertPEM, 0o600); err != nil {
		t.Fatalf("write server cert: %v", err)
	}
	if err := os.WriteFile(serverKeyFile, srvKeyPEM, 0o600); err != nil {
		t.Fatalf("write server key: %v", err)
	}

	// 3. Valid client certificate signed by trusted CA.
	cliKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "nef-peer.5gcore.local"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create client cert: %v", err)
	}
	cliLeaf, err := x509.ParseCertificate(cliDER)
	if err != nil {
		t.Fatalf("parse client cert: %v", err)
	}
	cliCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER})
	cliKeyDER, err := x509.MarshalECPrivateKey(cliKey)
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}
	cliKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: cliKeyDER})
	validClientCert, err := tls.X509KeyPair(cliCertPEM, cliKeyPEM)
	if err != nil {
		t.Fatalf("load valid client keypair: %v", err)
	}

	// 4. Untrusted client certificate signed by a rogue CA.
	rogueCAKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate rogue CA key: %v", err)
	}
	rogueCATmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "Rogue-CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rogueCADER, err := x509.CreateCertificate(rand.Reader, rogueCATmpl, rogueCATmpl, &rogueCAKey.PublicKey, rogueCAKey)
	if err != nil {
		t.Fatalf("create rogue CA cert: %v", err)
	}
	rogueCACert, err := x509.ParseCertificate(rogueCADER)
	if err != nil {
		t.Fatalf("parse rogue CA cert: %v", err)
	}
	rogueCliKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate rogue client key: %v", err)
	}
	rogueCliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11),
		Subject:      pkix.Name{CommonName: "attacker.local"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	rogueCliDER, err := x509.CreateCertificate(rand.Reader, rogueCliTmpl, rogueCACert, &rogueCliKey.PublicKey, rogueCAKey)
	if err != nil {
		t.Fatalf("create rogue client cert: %v", err)
	}
	rogueCliCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rogueCliDER})
	rogueCliKeyDER, err := x509.MarshalECPrivateKey(rogueCliKey)
	if err != nil {
		t.Fatalf("marshal rogue client key: %v", err)
	}
	rogueCliKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: rogueCliKeyDER})
	untrustedClientCert, err := tls.X509KeyPair(rogueCliCertPEM, rogueCliKeyPEM)
	if err != nil {
		t.Fatalf("load untrusted client keypair: %v", err)
	}

	return &testMTLSBundle{
		caFile:              caFile,
		serverCertFile:      serverCertFile,
		serverKeyFile:       serverKeyFile,
		caPool:              caPool,
		validClientCert:     validClientCert,
		validClientLeaf:     cliLeaf,
		untrustedClientCert: untrustedClientCert,
	}
}

func newTestGMLCGateway(t *testing.T) *GMLCGateway {
	t.Helper()

	nrf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "test-token",
			"expires_in":   3600,
		})
	}))
	t.Cleanup(nrf.Close)

	udm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"gpsis": []string{"msisdn-5511999990001"},
			"nssai": []map[string]any{{"sst": 1, "sd": "010203"}},
		})
	}))
	t.Cleanup(udm.Close)

	amf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"locationInfo": map[string]any{
				"cellId":            "460-00-1234",
				"tac":               "1a2b",
				"plmnId":            map[string]string{"mcc": "310", "mnc": "150"},
				"ageOfLocationInfo": 12,
			},
		})
	}))
	t.Cleanup(amf.Close)

	nrfClient := sbi.NewNrfClient(nrf.URL, "nf-gmlc-test", "gmlc", "secret")
	udmClient := sbi.NewNudmSDMClient(udm.URL, nrfClient)
	amfClient := sbi.NewNamfLocationClient(amf.URL, nrfClient)
	daemon := hss.NewHSSStateDaemon(1000, 0.8)

	return NewGMLCGateway(daemon, nil, nil, nil, udmClient, amfClient)
}

func reserveLocalAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve local addr: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitForTCP(t *testing.T, addr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for server at %s", addr)
}

func TestGMLCGatewayServeTLSMTLS(t *testing.T) {
	bundle := generateMTLSBundle(t)

	if err := sbi.InitMTLS(bundle.serverCertFile, bundle.serverKeyFile, bundle.caFile); err != nil {
		t.Fatalf("InitMTLS: %v", err)
	}

	gw := newTestGMLCGateway(t)
	addr := reserveLocalAddr(t)

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- gw.ServeTLS(addr, bundle.serverCertFile, bundle.serverKeyFile)
	}()

	waitForTCP(t, addr, 2*time.Second)

	const payload = `{"supi":"imsi-001010000000001","locationType":"CURRENT_LOCATION"}`
	endpoint := fmt.Sprintf("https://%s/nlmf-lcs/v1/test/provide-location", addr)

	t.Run("rejects client without certificate", func(t *testing.T) {
		unauthClient := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig:   &tls.Config{RootCAs: bundle.caPool, MinVersion: tls.VersionTLS12},
				ForceAttemptHTTP2: true,
			},
			Timeout: 2 * time.Second,
		}
		defer unauthClient.CloseIdleConnections()

		resp, err := unauthClient.Post(endpoint, "application/json", bytes.NewBufferString(payload))
		if err == nil {
			defer resp.Body.Close()
			t.Fatalf("expected TLS handshake error for unauthenticated client, got HTTP %d", resp.StatusCode)
		}
	})

	t.Run("rejects client with untrusted certificate", func(t *testing.T) {
		untrustedClient := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs: bundle.caPool,
					GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
						return &bundle.untrustedClientCert, nil
					},
					MinVersion: tls.VersionTLS12,
				},
				ForceAttemptHTTP2: true,
			},
			Timeout: 2 * time.Second,
		}
		defer untrustedClient.CloseIdleConnections()

		resp, err := untrustedClient.Post(endpoint, "application/json", bytes.NewBufferString(payload))
		if err == nil {
			defer resp.Body.Close()
			t.Fatalf("expected TLS handshake error for untrusted client cert, got HTTP %d", resp.StatusCode)
		}
	})

	t.Run("accepts client with CA-signed certificate", func(t *testing.T) {
		authClient := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs:      bundle.caPool,
					Certificates: []tls.Certificate{bundle.validClientCert},
					MinVersion:   tls.VersionTLS12,
				},
				ForceAttemptHTTP2: true,
			},
			Timeout: 2 * time.Second,
		}
		defer authClient.CloseIdleConnections()

		resp, err := authClient.Post(endpoint, "application/json", bytes.NewBufferString(payload))
		if err != nil {
			t.Fatalf("expected mTLS request to succeed, got error: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected HTTP 200, got %d", resp.StatusCode)
		}
		if resp.ProtoMajor != 2 {
			t.Errorf("expected HTTP/2, got %s", resp.Proto)
		}

		var body map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if body["supi"] != "imsi-001010000000001" {
			t.Errorf("unexpected supi: %v", body["supi"])
		}
		if body["cellId"] != "460-00-1234" {
			t.Errorf("unexpected cellId: %v", body["cellId"])
		}
	})

	select {
	case err := <-serveErr:
		t.Fatalf("ServeTLS exited unexpectedly: %v", err)
	default:
	}
}

func TestGMLCGatewayServeHTTPRequiresVerifiedPeer(t *testing.T) {
	bundle := generateMTLSBundle(t)
	gw := newTestGMLCGateway(t)

	const payload = `{"supi":"imsi-001010000000001","locationType":"CURRENT_LOCATION"}`

	t.Run("rejects request without TLS", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/nlmf-lcs/v1/test/provide-location", bytes.NewBufferString(payload))
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected HTTP 401 without TLS, got %d", rec.Code)
		}
	})

	t.Run("rejects request with unverified TLS peer", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/nlmf-lcs/v1/test/provide-location", bytes.NewBufferString(payload))
		req.TLS = &tls.ConnectionState{}
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected HTTP 401 without VerifiedChains, got %d", rec.Code)
		}
	})

	t.Run("allows request with verified peer chain", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/nlmf-lcs/v1/test/provide-location", bytes.NewBufferString(payload))
		req.TLS = &tls.ConnectionState{
			VerifiedChains: [][]*x509.Certificate{{bundle.validClientLeaf}},
		}
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected HTTP 200 with VerifiedChains, got %d (body: %s)", rec.Code, rec.Body.String())
		}
	})
}

func TestGMLCGatewayRejectsOversizedBody(t *testing.T) {
	bundle := generateMTLSBundle(t)
	gw := newTestGMLCGateway(t)

	oversizedPadding := bytes.Repeat([]byte("a"), int(MaxProvideLocationBodyBytes)+1024)
	oversizedPayload := fmt.Sprintf(`{"supi":"imsi-001010000000001","locationType":"%s"}`, string(oversizedPadding))

	req := httptest.NewRequest(http.MethodPost, "/nlmf-lcs/v1/test/provide-location", bytes.NewBufferString(oversizedPayload))
	req.TLS = &tls.ConnectionState{
		VerifiedChains: [][]*x509.Certificate{{bundle.validClientLeaf}},
	}
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected HTTP 413 for oversized body, got %d (body: %s)", rec.Code, rec.Body.String())
	}
}

func TestGMLCGatewayServerTimeoutsConfigured(t *testing.T) {
	bundle := generateMTLSBundle(t)
	gw := newTestGMLCGateway(t)

	srv := gw.newTLSServer("127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS12})
	if srv.ReadHeaderTimeout != DefaultGMLCReadHeaderTimeout || srv.ReadHeaderTimeout <= 0 {
		t.Fatalf("expected ReadHeaderTimeout=%v, got %v", DefaultGMLCReadHeaderTimeout, srv.ReadHeaderTimeout)
	}
	if srv.ReadTimeout != DefaultGMLCReadTimeout || srv.ReadTimeout <= 0 {
		t.Fatalf("expected ReadTimeout=%v, got %v", DefaultGMLCReadTimeout, srv.ReadTimeout)
	}
	if srv.WriteTimeout != DefaultGMLCWriteTimeout || srv.WriteTimeout <= 0 {
		t.Fatalf("expected WriteTimeout=%v, got %v", DefaultGMLCWriteTimeout, srv.WriteTimeout)
	}
	if srv.IdleTimeout != DefaultGMLCIdleTimeout || srv.IdleTimeout <= 0 {
		t.Fatalf("expected IdleTimeout=%v, got %v", DefaultGMLCIdleTimeout, srv.IdleTimeout)
	}

	// Verifica que ServeHTTP aplica deadline nas chamadas SBI downstream.
	nrf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "test-token",
			"expires_in":   3600,
		})
	}))
	t.Cleanup(nrf.Close)

	udmSlow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(500 * time.Millisecond):
			_ = json.NewEncoder(w).Encode(map[string]any{"gpsis": []string{"msisdn-5511999990001"}})
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(udmSlow.Close)

	amf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{})
	}))
	t.Cleanup(amf.Close)

	nrfClient := sbi.NewNrfClient(nrf.URL, "nf-gmlc-test", "gmlc", "secret")
	udmClient := sbi.NewNudmSDMClient(udmSlow.URL, nrfClient)
	amfClient := sbi.NewNamfLocationClient(amf.URL, nrfClient)
	daemon := hss.NewHSSStateDaemon(1000, 0.8)

	slowGW := NewGMLCGateway(daemon, nil, nil, nil, udmClient, amfClient)
	slowGW.config.RequestTimeout = 50 * time.Millisecond

	start := time.Now()
	req := httptest.NewRequest(http.MethodPost, "/nlmf-lcs/v1/test/provide-location", bytes.NewBufferString(`{"supi":"imsi-001010000000001"}`))
	req.TLS = &tls.ConnectionState{
		VerifiedChains: [][]*x509.Certificate{{bundle.validClientLeaf}},
	}
	rec := httptest.NewRecorder()
	slowGW.ServeHTTP(rec, req)
	elapsed := time.Since(start)

	if rec.Code == http.StatusOK {
		t.Fatalf("expected request timeout failure against slow UDM, got HTTP 200")
	}
	if elapsed >= 400*time.Millisecond {
		t.Fatalf("expected ServeHTTP to abort near RequestTimeout (50ms), took %v", elapsed)
	}
}

func TestGMLCServerConfigNewHTTPServerContract(t *testing.T) {
	cfg := DefaultGMLCServerConfig()
	if cfg.ShutdownTimeout != DefaultGMLCShutdownTimeout || cfg.ShutdownTimeout <= 0 {
		t.Fatalf("expected ShutdownTimeout=%v, got %v", DefaultGMLCShutdownTimeout, cfg.ShutdownTimeout)
	}

	h := http.NewServeMux()

	t.Run("applies defaults for zero config", func(t *testing.T) {
		srv := (GMLCServerConfig{}).NewHTTPServer("127.0.0.1:8080", h)
		if srv.Addr != "127.0.0.1:8080" {
			t.Fatalf("expected Addr=127.0.0.1:8080, got %q", srv.Addr)
		}
		if srv.Handler != h {
			t.Fatalf("expected Handler to match provided mux")
		}
		if srv.ReadHeaderTimeout != DefaultGMLCReadHeaderTimeout {
			t.Fatalf("expected ReadHeaderTimeout=%v, got %v", DefaultGMLCReadHeaderTimeout, srv.ReadHeaderTimeout)
		}
		if srv.ReadTimeout != DefaultGMLCReadTimeout {
			t.Fatalf("expected ReadTimeout=%v, got %v", DefaultGMLCReadTimeout, srv.ReadTimeout)
		}
		if srv.WriteTimeout != DefaultGMLCWriteTimeout {
			t.Fatalf("expected WriteTimeout=%v, got %v", DefaultGMLCWriteTimeout, srv.WriteTimeout)
		}
		if srv.IdleTimeout != DefaultGMLCIdleTimeout {
			t.Fatalf("expected IdleTimeout=%v, got %v", DefaultGMLCIdleTimeout, srv.IdleTimeout)
		}
	})

	t.Run("preserves positive custom overrides", func(t *testing.T) {
		custom := GMLCServerConfig{
			ReadHeaderTimeout: 2 * time.Second,
			ReadTimeout:       4 * time.Second,
			WriteTimeout:      6 * time.Second,
			IdleTimeout:       8 * time.Second,
		}
		srv := custom.NewHTTPServer("127.0.0.1:9090", h)
		if srv.ReadHeaderTimeout != 2*time.Second ||
			srv.ReadTimeout != 4*time.Second ||
			srv.WriteTimeout != 6*time.Second ||
			srv.IdleTimeout != 8*time.Second {
			t.Fatalf("expected custom timeouts to be preserved, got %+v", srv)
		}
	})
}
