// Command udm-bridge replaces the HSS simulator with an interface to a real
// UDM (HTTP/2 SBI TS 29.503, or Diameter S6a), falling back to the local HSS
// store only when the UDM is unreachable.
//
// It exposes:
//   - a Diameter server (S6a ULR/AIR, SLg PLR) over mTLS for the DRA/AMF leg
//   - a GMLC northbound HTTPS API over mTLS with Bearer token authentication
//
// Usage:
//
//	udm-bridge -listen 127.0.0.1:3868 -gmlc 127.0.0.1:8080 \
//	           -cert server.crt -key server.key -ca ca.crt \
//	           -auth-token-file token.txt -allowed-peers arkhe-lcs.dra
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"arkhe-lcs/api"
	"arkhe-lcs/internal/diamserver"
	"arkhe-lcs/internal/hss"
	"arkhe-lcs/internal/ring"
	"arkhe-lcs/internal/sbi"
	"arkhe-lcs/internal/udm"
)

type bridgeConfig struct {
	listen       string
	gmlcAddr     string
	certFile     string
	keyFile      string
	caFile       string
	authToken    string
	allowedPeers []string
	insecureDev  bool
}

func main() {
	listen := flag.String("listen", "127.0.0.1:3868", "Diameter listen address (TLS over TCP)")
	gmlcAddr := flag.String("gmlc", "127.0.0.1:8080", "GMLC HTTPS API listen address")
	udmURL := flag.String("udm", "", "real UDM SBI base URL, e.g. https://udm.example.net or diameter://hss.example.net:3868")
	hssFile := flag.String("hss", "", "JSON file seeding the local HSS store (fallback)")
	capacity := flag.Float64("capacity", 1000, "pipeline capacity in TPS for throttling")
	ringSize := flag.Int("ring", 4096, "event ring buffer capacity")

	// mTLS and authentication flags.
	certFile := flag.String("cert", "", "path to TLS server certificate PEM (required unless -insecure-dev)")
	keyFile := flag.String("key", "", "path to TLS server private key PEM (required unless -insecure-dev)")
	caFile := flag.String("ca", "", "path to CA bundle PEM for mTLS client verification (required unless -insecure-dev)")
	authTokenFlag := flag.String("auth-token", "", "expected Bearer token for GMLC API (or set -auth-token-file / UDM_BRIDGE_AUTH_TOKEN)")
	authTokenFile := flag.String("auth-token-file", "", "path to file containing expected Bearer token for GMLC API")
	allowedPeersFlag := flag.String("allowed-peers", "", "comma-separated allowlist of Diameter peer identities (Origin-Host / cert CN or SAN)")
	insecureDev := flag.Bool("insecure-dev", false, "allow running without TLS or auth on loopback addresses only (local development)")
	flag.Parse()

	authToken, err := resolveAuthToken(*authTokenFlag, *authTokenFile)
	if err != nil {
		log.Fatalf("auth config: %v", err)
	}

	cfg := bridgeConfig{
		listen:       *listen,
		gmlcAddr:     *gmlcAddr,
		certFile:     *certFile,
		keyFile:      *keyFile,
		caFile:       *caFile,
		authToken:    authToken,
		allowedPeers: parseAllowedPeers(*allowedPeersFlag),
		insecureDev:  *insecureDev,
	}
	if err := validateConfig(cfg); err != nil {
		log.Fatalf("udm-bridge: invalid configuration: %v", err)
	}

	var serverTLS *tls.Config
	if !cfg.insecureDev {
		if err := sbi.InitMTLS(cfg.certFile, cfg.keyFile, cfg.caFile); err != nil {
			log.Fatalf("udm-bridge: mTLS init failed: %v", err)
		}
		serverTLS, err = sbi.ServerTLSConfig()
		if err != nil {
			log.Fatalf("udm-bridge: server TLS config failed: %v", err)
		}
	} else {
		log.Printf("udm-bridge: WARNING running in -insecure-dev mode on loopback only (TLS/auth disabled)")
	}

	store := hss.NewStore()
	if *hssFile != "" {
		if err := seedStore(store, *hssFile); err != nil {
			log.Fatalf("seed hss: %v", err)
		}
	}
	store.Seed(sampleSubscribers()...)

	primary := newPrimary(*udmURL)
	local := udm.NewLocal(store)
	var client udm.Client
	if primary != nil {
		client = udm.NewBridge(primary, local)
		log.Printf("udm-bridge: primary transport %s (fallback local)", primary.Name())
	} else {
		client = local
		log.Printf("udm-bridge: WARNING no real UDM configured; serving local only")
	}

	rb, err := ring.New(*ringSize)
	if err != nil {
		log.Fatalf("ring: %v", err)
	}

	// Diameter server for the DRA/AMF leg.
	handler := diamserver.NewHandler(client, rb, *capacity, "arkhe-lcs.udm", "arkhe")
	handler.SetPeerAuth(cfg.allowedPeers, !cfg.insecureDev)

	var ln net.Listener
	if !cfg.insecureDev {
		diamTLS := serverTLS.Clone()
		diamTLS.NextProtos = nil
		ln, err = tls.Listen("tcp", cfg.listen, diamTLS)
	} else {
		ln, err = net.Listen("tcp", cfg.listen)
	}
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		log.Printf("udm-bridge: Diameter server on %s (mTLS=%v)", ln.Addr(), !cfg.insecureDev)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handler.Serve(conn)
		}
	}()

	// GMLC northbound.
	gm := api.NewGMLCServer(client)
	mux := http.NewServeMux()
	if !cfg.insecureDev || cfg.authToken != "" {
		mux.Handle("GET /v1/subscriber/{imsi}", api.BearerAuthFunc(cfg.authToken, gm.SubscriberHandler))
		mux.Handle("GET /v1/vectors/{imsi}", api.BearerAuthFunc(cfg.authToken, gm.VectorHandler))
	} else {
		mux.HandleFunc("GET /v1/subscriber/{imsi}", gm.SubscriberHandler)
		mux.HandleFunc("GET /v1/vectors/{imsi}", gm.VectorHandler)
	}
	srv := &http.Server{
		Addr:              cfg.gmlcAddr,
		Handler:           mux,
		TLSConfig:         serverTLS,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		log.Printf("udm-bridge: GMLC API on %s (mTLS=%v)", cfg.gmlcAddr, !cfg.insecureDev)
		var serveErr error
		if !cfg.insecureDev {
			serveErr = srv.ListenAndServeTLS(cfg.certFile, cfg.keyFile)
		} else {
			serveErr = srv.ListenAndServe()
		}
		if serveErr != nil && serveErr != http.ErrServerClosed {
			log.Fatalf("gmlc: %v", serveErr)
		}
	}()

	// Tick reporting TPS / throttle.
	go func() {
		for {
			time.Sleep(5 * time.Second)
			log.Printf("udm-bridge: served=%d throttle=%.2f", handler.Served(), handler.ThrottleFactor())
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	_ = srv.Shutdown(context.Background())
	log.Printf("udm-bridge: stopped")
}

func resolveAuthToken(tokenFlag, tokenFile string) (string, error) {
	if tokenFlag != "" {
		return strings.TrimSpace(tokenFlag), nil
	}
	if tokenFile != "" {
		data, err := os.ReadFile(tokenFile)
		if err != nil {
			return "", fmt.Errorf("read auth token file: %w", err)
		}
		return strings.TrimSpace(string(data)), nil
	}
	if env := strings.TrimSpace(os.Getenv("UDM_BRIDGE_AUTH_TOKEN")); env != "" {
		return env, nil
	}
	return "", nil
}

func parseAllowedPeers(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validateConfig(cfg bridgeConfig) error {
	if cfg.insecureDev {
		if !isLoopbackAddr(cfg.listen) || !isLoopbackAddr(cfg.gmlcAddr) {
			return errors.New("-insecure-dev is only permitted on loopback addresses (e.g. 127.0.0.1)")
		}
		return nil
	}
	if cfg.certFile == "" || cfg.keyFile == "" || cfg.caFile == "" {
		return errors.New("TLS configuration (-cert, -key, -ca) is required unless -insecure-dev is set")
	}
	if cfg.authToken == "" {
		return errors.New("authentication token (-auth-token, -auth-token-file, or UDM_BRIDGE_AUTH_TOKEN) is required unless -insecure-dev is set")
	}
	return nil
}

// newPrimary builds the real-UDM transport from the -udm flag, or nil.
func newPrimary(url string) udm.Client {
	switch {
	case url == "":
		return nil
	case strings.HasPrefix(url, "diameter://"):
		addr := strings.TrimPrefix(url, "diameter://")
		return udm.NewDiameter(addr, "arkhe-lcs.dra", "arkhe")
	default:
		return udm.NewHTTP2(url)
	}
}

func seedStore(store *hss.Store, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var subs []hss.Subscriber
	if err := json.Unmarshal(data, &subs); err != nil {
		return err
	}
	store.Seed(subs...)
	return nil
}

func sampleSubscribers() []hss.Subscriber {
	return []hss.Subscriber{
		{IMSI: "001010000000001", MSISDN: "5511999990001", Slice: hss.SliceInfo{SST: "1", SD: "010203"}},
		{IMSI: "001010000000002", MSISDN: "5511999990002", Slice: hss.SliceInfo{SST: "1", SD: "010204"}},
		{IMSI: "001010000000003", MSISDN: "5511999990003", Slice: hss.SliceInfo{SST: "2", SD: "010205"}},
	}
}
