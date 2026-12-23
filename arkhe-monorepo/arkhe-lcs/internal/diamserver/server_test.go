package diamserver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"arkhe-lcs/internal/hss"
	"arkhe-lcs/internal/ring"
	"arkhe-lcs/internal/udm"
	"arkhe-lcs/pkg/diameter"
)

type diamTestPKI struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caPool *x509.CertPool
}

func newDiamTestPKI(t *testing.T) *diamTestPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "diam-test-ca"},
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
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	return &diamTestPKI{caCert: caCert, caKey: caKey, caPool: pool}
}

func (p *diamTestPKI) issueCert(t *testing.T, cn string, dnsNames []string, ips []net.IP, eku x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{eku},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	cert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	return cert
}

func newTestHandler(t *testing.T, allowedPeers []string) *Handler {
	t.Helper()
	store := hss.NewStore()
	store.Seed(hss.Subscriber{
		IMSI:   "001010000000001",
		MSISDN: "5511999990001",
		Slice:  hss.SliceInfo{SST: "1", SD: "010203"},
	})
	rb, err := ring.New(64)
	if err != nil {
		t.Fatalf("ring.New: %v", err)
	}
	h := NewHandler(udm.NewLocal(store), rb, 1000, "arkhe-lcs.udm", "arkhe")
	h.SetPeerAuth(allowedPeers, true)
	return h
}

func startMTLSServer(t *testing.T, pki *diamTestPKI, h *Handler) net.Listener {
	t.Helper()
	srvCert := pki.issueCert(t, "arkhe-lcs.udm", []string{"arkhe-lcs.udm"}, []net.IP{net.ParseIP("127.0.0.1")}, x509.ExtKeyUsageServerAuth)
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pki.caPool,
		MinVersion:   tls.VersionTLS12,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go h.Serve(c)
		}
	}()
	return ln
}

func TestDiameterRejectsPlaintextWhenMTLSRequired(t *testing.T) {
	h := newTestHandler(t, []string{"dra-1.arkhe"})
	c1, c2 := net.Pipe()
	defer c1.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		h.Serve(c2)
	}()

	cer := diameter.NewCER("dra-1.arkhe", "arkhe", 1, 1)
	b, _ := cer.Encode()
	_, _ = c1.Write(b)
	<-done

	if h.Served() != 0 {
		t.Fatalf("expected 0 served commands on plaintext conn, got %d", h.Served())
	}
}

func TestDiameterRejectsPeerNotInAllowlistOrCertMismatch(t *testing.T) {
	pki := newDiamTestPKI(t)
	h := newTestHandler(t, []string{"dra-allowed.arkhe"})
	ln := startMTLSServer(t, pki, h)
	defer ln.Close()

	cases := []struct {
		name       string
		certCN     string
		originHost string
	}{
		{
			name:       "peer not in allowlist",
			certCN:     "dra-rogue.arkhe",
			originHost: "dra-rogue.arkhe",
		},
		{
			name:       "spoofed origin-host mismatching cert identity",
			certCN:     "dra-rogue.arkhe",
			originHost: "dra-allowed.arkhe",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clientCert := pki.issueCert(t, tc.certCN, []string{tc.certCN}, nil, x509.ExtKeyUsageClientAuth)
			conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
				RootCAs:      pki.caPool,
				Certificates: []tls.Certificate{clientCert},
				ServerName:   "127.0.0.1",
			})
			if err != nil {
				t.Fatalf("tls.Dial: %v", err)
			}
			defer conn.Close()

			cer := diameter.NewCER(tc.originHost, "arkhe", 10, 20)
			frame, err := cer.Encode()
			if err != nil {
				t.Fatalf("Encode CER: %v", err)
			}
			if _, err := conn.Write(frame); err != nil {
				t.Fatalf("write CER: %v", err)
			}

			parser := diameter.NewFrameParser()
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			msgs, err := parser.Read(conn)
			if err != nil {
				t.Fatalf("read CEA: %v", err)
			}
			if len(msgs) == 0 || msgs[0].Get(diameter.AVPResultCode).Uint32() != diamResultNoCommonSecurity {
				t.Fatalf("expected CEA with result code %d, got %+v", diamResultNoCommonSecurity, msgs)
			}

			// Attempt to send ULR after rejected CER; server must have closed the connection.
			ulr := diameter.NewUpdateLocationRequest("001010000000001", tc.originHost, "arkhe", "arkhe", 11, 21)
			ulrBytes, _ := ulr.Encode()
			_, _ = conn.Write(ulrBytes)
			_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			if resp, rerr := parser.Read(conn); rerr == nil && len(resp) > 0 {
				t.Fatalf("expected connection closed after rejected CER, got %+v", resp)
			}
		})
	}

	if h.Served() != 0 {
		t.Fatalf("expected 0 dispatched commands for unauthorized peers, got %d", h.Served())
	}
}

func TestDiameterAllowsAuthorizedMTLSPeer(t *testing.T) {
	pki := newDiamTestPKI(t)
	h := newTestHandler(t, []string{"dra-allowed.arkhe"})
	ln := startMTLSServer(t, pki, h)
	defer ln.Close()

	clientCert := pki.issueCert(t, "dra-allowed.arkhe", []string{"dra-allowed.arkhe"}, nil, x509.ExtKeyUsageClientAuth)
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		RootCAs:      pki.caPool,
		Certificates: []tls.Certificate{clientCert},
		ServerName:   "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	defer conn.Close()

	// 1. CER -> CEA 2001
	cer := diameter.NewCER("dra-allowed.arkhe", "arkhe", 1, 2)
	frame, _ := cer.Encode()
	if _, err := conn.Write(frame); err != nil {
		t.Fatalf("write CER: %v", err)
	}
	parser := diameter.NewFrameParser()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	msgs, err := parser.Read(conn)
	if err != nil || len(msgs) == 0 {
		t.Fatalf("read CEA: msgs=%d err=%v", len(msgs), err)
	}
	if rc := msgs[0].Get(diameter.AVPResultCode).Uint32(); rc != 2001 {
		t.Fatalf("CEA result code: got %d, want 2001", rc)
	}

	// 2. ULR -> ULA 2001 with MSISDN
	ulr := diameter.NewUpdateLocationRequest("001010000000001", "dra-allowed.arkhe", "arkhe", "arkhe", 3, 4)
	ulrBytes, _ := ulr.Encode()
	if _, err := conn.Write(ulrBytes); err != nil {
		t.Fatalf("write ULR: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	msgs, err = parser.Read(conn)
	if err != nil || len(msgs) == 0 {
		t.Fatalf("read ULA: msgs=%d err=%v", len(msgs), err)
	}
	if rc := msgs[0].Get(diameter.AVPResultCode).Uint32(); rc != 2001 {
		t.Fatalf("ULA result code: got %d, want 2001", rc)
	}
	if msisdn := msgs[0].GetString(1401); msisdn != "5511999990001" {
		t.Fatalf("ULA MSISDN: got %q, want 5511999990001", msisdn)
	}

	// 3. AIR -> AIA 2001
	air := &diameter.Message{
		Header: diameter.Header{
			Flags:         diameter.FlagRequest | diameter.FlagProxiable,
			CommandCode:   diameter.CmdAuthenticationInfo,
			ApplicationID: diameter.AppS6a,
			HopByHop:      5,
			EndToEnd:      6,
		},
		AVPs: []diameter.AVP{
			diameter.NewAVP(diameter.AVPOriginHost, "dra-allowed.arkhe"),
			diameter.NewAVP(diameter.AVPOriginRealm, "arkhe"),
			diameter.NewAVP(diameter.AVPUserIdentity, "001010000000001"),
		},
	}
	airBytes, _ := air.Encode()
	if _, err := conn.Write(airBytes); err != nil {
		t.Fatalf("write AIR: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	msgs, err = parser.Read(conn)
	if err != nil || len(msgs) == 0 {
		t.Fatalf("read AIA: msgs=%d err=%v", len(msgs), err)
	}
	if rc := msgs[0].Get(diameter.AVPResultCode).Uint32(); rc != 2001 {
		t.Fatalf("AIA result code: got %d, want 2001", rc)
	}
}

type hangingUDMClient struct {
	ulrCtxErr      atomic.Value
	airCtxErr      atomic.Value
	ulrSawDeadline atomic.Bool
	airSawDeadline atomic.Bool
}

func (c *hangingUDMClient) GetSubscriberData(ctx context.Context, imsi string) (udm.SubscriberData, error) {
	if _, ok := ctx.Deadline(); ok {
		c.ulrSawDeadline.Store(true)
	}
	<-ctx.Done()
	c.ulrCtxErr.Store(ctx.Err())
	return udm.SubscriberData{}, ctx.Err()
}

func (c *hangingUDMClient) AuthenticationInformation(ctx context.Context, imsi, snName string, numVectors int) ([]udm.AuthVector, error) {
	if _, ok := ctx.Deadline(); ok {
		c.airSawDeadline.Store(true)
	}
	<-ctx.Done()
	c.airCtxErr.Store(ctx.Err())
	return nil, ctx.Err()
}

func (c *hangingUDMClient) Name() string { return "hanging-mock" }

func TestHandlerThrottleFactorConcurrentNoRaceAndEvictsClosedPeers(t *testing.T) {
	t.Run("concurrent Serve and ThrottleFactor without race and evicts closed peers", func(t *testing.T) {
		h := newTestHandler(t, []string{"dra-race.arkhe"})
		h.SetPeerAuth([]string{"dra-race.arkhe"}, false)

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		defer ln.Close()

		var serveWG sync.WaitGroup
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				serveWG.Add(1)
				go func(conn net.Conn) {
					defer serveWG.Done()
					h.Serve(conn)
				}(c)
			}
		}()

		stopThrottle := make(chan struct{})
		var throttleWG sync.WaitGroup
		throttleWG.Add(1)
		go func() {
			defer throttleWG.Done()
			for {
				select {
				case <-stopThrottle:
					return
				default:
					_ = h.ThrottleFactor()
				}
			}
		}()

		const numPeers = 6
		var peerWG sync.WaitGroup
		errCh := make(chan error, numPeers)
		for p := 0; p < numPeers; p++ {
			peerWG.Add(1)
			go func(peerID int) {
				defer peerWG.Done()
				conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
				if err != nil {
					errCh <- err
					return
				}
				defer conn.Close()

				parser := diameter.NewFrameParser()
				cer := diameter.NewCER("dra-race.arkhe", "arkhe", uint32(peerID*1000+1), uint32(peerID*1000+1))
				frame, err := cer.Encode()
				if err != nil {
					errCh <- err
					return
				}
				if _, err := conn.Write(frame); err != nil {
					errCh <- err
					return
				}
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				if msgs, err := parser.Read(conn); err != nil || len(msgs) == 0 || msgs[0].Get(diameter.AVPResultCode).Uint32() != 2001 {
					errCh <- errors.New("failed to read CEA")
					return
				}

				// Run past 1s so meter.inc() updates m.rate while ThrottleFactor() reads it concurrently.
				deadline := time.Now().Add(1100 * time.Millisecond)
				seq := uint32(2)
				for time.Now().Before(deadline) {
					dwr := &diameter.Message{
						Header: diameter.Header{
							Flags:         diameter.FlagRequest,
							CommandCode:   diameter.CmdDeviceWatchdog,
							ApplicationID: diameter.AppBase,
							HopByHop:      uint32(peerID*1000) + seq,
							EndToEnd:      uint32(peerID*1000) + seq,
						},
					}
					seq++
					b, err := dwr.Encode()
					if err != nil {
						errCh <- err
						return
					}
					if _, err := conn.Write(b); err != nil {
						errCh <- err
						return
					}
					_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
					if msgs, err := parser.Read(conn); err != nil || len(msgs) == 0 {
						errCh <- errors.New("failed to read DWA")
						return
					}
					time.Sleep(15 * time.Millisecond)
				}
			}(p)
		}

		peerWG.Wait()
		_ = ln.Close()
		serveWG.Wait()
		close(stopThrottle)
		throttleWG.Wait()
		close(errCh)

		for err := range errCh {
			t.Fatalf("peer error: %v", err)
		}

		h.mu.Lock()
		remaining := len(h.tps)
		h.mu.Unlock()
		if remaining != 0 {
			t.Fatalf("expected all closed peers to be evicted from h.tps, got %d remaining", remaining)
		}
		if tf := h.ThrottleFactor(); tf != 0 {
			t.Fatalf("expected zero-load ThrottleFactor 0 after peer eviction, got %v", tf)
		}
	})

	t.Run("handleULR and handleAIR enforce configurable UDMTimeout deterministically", func(t *testing.T) {
		rb, err := ring.New(64)
		if err != nil {
			t.Fatalf("ring.New: %v", err)
		}
		mockUDM := &hangingUDMClient{}
		h := NewHandler(mockUDM, rb, 1000, "arkhe-lcs.udm", "arkhe")
		h.SetPeerAuth([]string{"dra-timeout.arkhe"}, false)
		h.UDMTimeout = 60 * time.Millisecond

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		defer ln.Close()

		var serveWG sync.WaitGroup
		serveWG.Add(1)
		go func() {
			defer serveWG.Done()
			c, err := ln.Accept()
			if err != nil {
				return
			}
			h.Serve(c)
		}()

		conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("net.Dial: %v", err)
		}
		parser := diameter.NewFrameParser()

		// 1. CER -> CEA 2001
		cerBytes, _ := diameter.NewCER("dra-timeout.arkhe", "arkhe", 1, 1).Encode()
		if _, err := conn.Write(cerBytes); err != nil {
			t.Fatalf("write CER: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if msgs, err := parser.Read(conn); err != nil || len(msgs) == 0 || msgs[0].Get(diameter.AVPResultCode).Uint32() != 2001 {
			t.Fatalf("read CEA: msgs=%+v err=%v", msgs, err)
		}

		// 2. ULR -> must time out deterministically and reply 5001
		ulrStart := time.Now()
		ulrBytes, _ := diameter.NewUpdateLocationRequest("001010000000001", "dra-timeout.arkhe", "arkhe", "arkhe", 2, 2).Encode()
		if _, err := conn.Write(ulrBytes); err != nil {
			t.Fatalf("write ULR: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(1 * time.Second))
		msgs, err := parser.Read(conn)
		if err != nil || len(msgs) == 0 {
			t.Fatalf("read ULA after UDM timeout: msgs=%d err=%v", len(msgs), err)
		}
		if elapsed := time.Since(ulrStart); elapsed > 500*time.Millisecond {
			t.Fatalf("ULR took too long to time out: %v", elapsed)
		}
		if rc := msgs[0].Get(diameter.AVPResultCode).Uint32(); rc != 5001 {
			t.Fatalf("ULA result code on UDM timeout: got %d, want 5001", rc)
		}
		if !mockUDM.ulrSawDeadline.Load() {
			t.Fatal("handleULR did not propagate context deadline to udm.Client")
		}
		if gotErr, _ := mockUDM.ulrCtxErr.Load().(error); !errors.Is(gotErr, context.DeadlineExceeded) {
			t.Fatalf("mock UDM ULR ctx error: got %v, want context.DeadlineExceeded", gotErr)
		}

		// 3. AIR -> must time out deterministically and reply 5001
		airStart := time.Now()
		air := &diameter.Message{
			Header: diameter.Header{
				Flags:         diameter.FlagRequest | diameter.FlagProxiable,
				CommandCode:   diameter.CmdAuthenticationInfo,
				ApplicationID: diameter.AppS6a,
				HopByHop:      3,
				EndToEnd:      3,
			},
			AVPs: []diameter.AVP{
				diameter.NewAVP(diameter.AVPOriginHost, "dra-timeout.arkhe"),
				diameter.NewAVP(diameter.AVPOriginRealm, "arkhe"),
				diameter.NewAVP(diameter.AVPUserIdentity, "001010000000001"),
			},
		}
		airBytes, _ := air.Encode()
		if _, err := conn.Write(airBytes); err != nil {
			t.Fatalf("write AIR: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(1 * time.Second))
		msgs, err = parser.Read(conn)
		if err != nil || len(msgs) == 0 {
			t.Fatalf("read AIA after UDM timeout: msgs=%d err=%v", len(msgs), err)
		}
		if elapsed := time.Since(airStart); elapsed > 500*time.Millisecond {
			t.Fatalf("AIR took too long to time out: %v", elapsed)
		}
		if rc := msgs[0].Get(diameter.AVPResultCode).Uint32(); rc != 5001 {
			t.Fatalf("AIA result code on UDM timeout: got %d, want 5001", rc)
		}
		if !mockUDM.airSawDeadline.Load() {
			t.Fatal("handleAIR did not propagate context deadline to udm.Client")
		}
		if gotErr, _ := mockUDM.airCtxErr.Load().(error); !errors.Is(gotErr, context.DeadlineExceeded) {
			t.Fatalf("mock UDM AIR ctx error: got %v, want context.DeadlineExceeded", gotErr)
		}

		_ = conn.Close()
		serveWG.Wait()

		h.mu.Lock()
		remaining := len(h.tps)
		h.mu.Unlock()
		if remaining != 0 {
			t.Fatalf("expected peer evicted from h.tps after close, got %d", remaining)
		}
	})
}
