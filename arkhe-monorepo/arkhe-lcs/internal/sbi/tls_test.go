package sbi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type testPKI struct {
	caCert     *x509.Certificate
	caKey      *ecdsa.PrivateKey
	caPEM      []byte
	caPool     *x509.CertPool
	caFile     string
	serverCert string
	serverKey  string
}

func generateTestPKI(t *testing.T, dir string) *testPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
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
	if err := os.WriteFile(caFile, caPEM, 0600); err != nil {
		t.Fatalf("write CA: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	pki := &testPKI{
		caCert: caCert,
		caKey:  caKey,
		caPEM:  caPEM,
		caPool: pool,
		caFile: caFile,
	}
	pki.serverCert, pki.serverKey = pki.issueLeaf(t, dir, "server", "127.0.0.1", []net.IP{net.ParseIP("127.0.0.1")}, x509.ExtKeyUsageServerAuth)
	return pki
}

func (p *testPKI) issueLeaf(t *testing.T, dir, prefix, cn string, ips []net.IP, eku x509.ExtKeyUsage) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		IPAddresses:  ips,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{eku},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certFile := filepath.Join(dir, prefix+".crt")
	keyFile := filepath.Join(dir, prefix+".key")
	if err := os.WriteFile(certFile, certPEM, 0600); err != nil {
		t.Fatalf("write leaf cert: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0600); err != nil {
		t.Fatalf("write leaf key: %v", err)
	}
	return certFile, keyFile
}

func TestServerTLSConfigRequiresClientCert(t *testing.T) {
	resetTLS()
	t.Cleanup(resetTLS)

	if _, err := ServerTLSConfig(); err == nil {
		t.Fatal("expected ServerTLSConfig to fail before InitMTLS")
	}

	resetTLS()
	dir := t.TempDir()
	pki := generateTestPKI(t, dir)
	if err := InitMTLS(pki.serverCert, pki.serverKey, pki.caFile); err != nil {
		t.Fatalf("InitMTLS: %v", err)
	}

	srvCfg, err := ServerTLSConfig()
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	if srvCfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("ClientAuth: got %v, want RequireAndVerifyClientCert", srvCfg.ClientAuth)
	}
	if srvCfg.ClientCAs == nil {
		t.Fatal("ClientCAs must not be nil")
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	// Accept loop that forces the TLS handshake to complete on each connection.
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
				var b [1]byte
				_, _ = conn.Read(b[:])
			}(c)
		}
	}()

	// 1. Client without certificate must fail TLS handshake.
	noCertConn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		RootCAs:    pki.caPool,
		ServerName: "127.0.0.1",
	})
	if err == nil {
		// In TLS 1.3 the server's certificate_required alert may arrive on first read.
		var buf [1]byte
		_, readErr := noCertConn.Read(buf[:])
		_ = noCertConn.Close()
		if readErr == nil {
			t.Fatal("expected connection without client cert to fail TLS handshake")
		}
	}

	// 2. Client with certificate from an untrusted CA must fail TLS handshake.
	rogueDir := t.TempDir()
	roguePKI := generateTestPKI(t, rogueDir)
	rogueCertFile, rogueKeyFile := roguePKI.issueLeaf(t, rogueDir, "rogue-client", "rogue.peer", nil, x509.ExtKeyUsageClientAuth)
	rogueCert, err := tls.LoadX509KeyPair(rogueCertFile, rogueKeyFile)
	if err != nil {
		t.Fatalf("load rogue cert: %v", err)
	}
	rogueConn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		RootCAs:      pki.caPool,
		Certificates: []tls.Certificate{rogueCert},
		ServerName:   "127.0.0.1",
	})
	if err == nil {
		var buf [1]byte
		_, readErr := rogueConn.Read(buf[:])
		_ = rogueConn.Close()
		if readErr == nil {
			t.Fatal("expected connection with untrusted client cert to fail TLS handshake")
		}
	}

	// 3. Client with CA-signed certificate must succeed.
	validCertFile, validKeyFile := pki.issueLeaf(t, dir, "valid-client", "gmlc.arkhe", nil, x509.ExtKeyUsageClientAuth)
	validCert, err := tls.LoadX509KeyPair(validCertFile, validKeyFile)
	if err != nil {
		t.Fatalf("load valid client cert: %v", err)
	}
	validConn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		RootCAs:      pki.caPool,
		Certificates: []tls.Certificate{validCert},
		ServerName:   "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("expected CA-signed client cert to succeed, got: %v", err)
	}
	if _, err := validConn.Write([]byte{1}); err != nil {
		t.Fatalf("write over mTLS conn failed: %v", err)
	}
	_ = validConn.Close()
}

func TestPqcHybridMTLSAndStrictDowngradeRejection(t *testing.T) {
	resetTLS()
	t.Cleanup(resetTLS)

	dir := t.TempDir()
	pki := generateTestPKI(t, dir)
	if err := InitMTLS(pki.serverCert, pki.serverKey, pki.caFile); err != nil {
		t.Fatalf("InitMTLS: %v", err)
	}

	// 1. Perfil padrão habilita TLS 1.3 e prioriza X25519MLKEM768.
	clientCfg := GetTLSConfig()
	if clientCfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("GetTLSConfig MinVersion: got %#x, want TLS 1.3 (%#x)", clientCfg.MinVersion, tls.VersionTLS13)
	}
	if len(clientCfg.CurvePreferences) == 0 || clientCfg.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatalf("GetTLSConfig CurvePreferences[0]: got %v, want X25519MLKEM768", clientCfg.CurvePreferences)
	}

	// 2. Modo pqc_strict falha explicitamente se o grupo híbrido for desabilitado.
	invalidStrict := PqcTLSProfile{
		Mode:                  PqcStrict,
		HybridKEMEnabled:      false,
		TransitionDeadlineUTC: PqcTransitionDeadlineUTC,
	}
	if _, err := ServerTLSConfigWithProfile(invalidStrict); err == nil {
		t.Fatal("esperado erro fail-closed ao desabilitar X25519MLKEM768 em modo pqc_strict")
	}

	// 3. Servidor pqc_strict aceita cliente híbrido X25519MLKEM768 e rejeita downgrade clássico ou TLS 1.2.
	strictSrvCfg, err := ServerTLSConfigWithProfile(StrictPqcTLSProfile())
	if err != nil {
		t.Fatalf("ServerTLSConfigWithProfile(strict): %v", err)
	}
	if len(strictSrvCfg.CurvePreferences) != 1 || strictSrvCfg.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatalf("strict CurvePreferences: got %v, want [X25519MLKEM768]", strictSrvCfg.CurvePreferences)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", strictSrvCfg)
	if err != nil {
		t.Fatalf("tls.Listen(strict): %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
				var b [1]byte
				_, _ = conn.Read(b[:])
			}(c)
		}
	}()

	validCertFile, validKeyFile := pki.issueLeaf(t, dir, "pqc-client", "gmlc.arkhe", nil, x509.ExtKeyUsageClientAuth)
	validCert, err := tls.LoadX509KeyPair(validCertFile, validKeyFile)
	if err != nil {
		t.Fatalf("load client cert: %v", err)
	}

	// 3a. Cliente híbrido (X25519MLKEM768) sucede em TLS 1.3.
	hybridConn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		RootCAs:          pki.caPool,
		Certificates:     []tls.Certificate{validCert},
		ServerName:       "127.0.0.1",
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	if err != nil {
		t.Fatalf("cliente híbrido X25519MLKEM768 deveria suceder em pqc_strict: %v", err)
	}
	if hybridConn.ConnectionState().Version != tls.VersionTLS13 {
		t.Fatalf("versão negociada: got %#x, want TLS 1.3", hybridConn.ConnectionState().Version)
	}
	_ = hybridConn.Close()

	// 3b. Cliente clássico (apenas X25519) deve ser rejeitado em pqc_strict.
	classicalConn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		RootCAs:          pki.caPool,
		Certificates:     []tls.Certificate{validCert},
		ServerName:       "127.0.0.1",
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	})
	if err == nil {
		var buf [1]byte
		_, readErr := classicalConn.Read(buf[:])
		_ = classicalConn.Close()
		if readErr == nil {
			t.Fatal("servidor pqc_strict deveria rejeitar cliente clássico X25519 sem X25519MLKEM768")
		}
	}

	// 3c. Cliente TLS 1.2 deve ser rejeitado em pqc_strict.
	tls12Conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		RootCAs:      pki.caPool,
		Certificates: []tls.Certificate{validCert},
		ServerName:   "127.0.0.1",
		MaxVersion:   tls.VersionTLS12,
	})
	if err == nil {
		_ = tls12Conn.Close()
		t.Fatal("servidor pqc_strict deveria rejeitar downgrade para TLS 1.2")
	}
}
