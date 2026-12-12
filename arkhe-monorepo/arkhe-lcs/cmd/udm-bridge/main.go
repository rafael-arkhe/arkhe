// Command udm-bridge replaces the HSS simulator with an interface to a real
// UDM (HTTP/2 SBI TS 29.503, or Diameter S6a), falling back to the local HSS
// store only when the UDM is unreachable.
//
// It exposes:
//   - a Diameter server (S6a ULR/AIR, SLg PLR) on 127.0.0.1:3868 for the DRA/AMF leg
//   - a GMLC northbound HTTP API on 127.0.0.1:8080 (protected by Bearer token)
//
// Both listeners bind to loopback by default and are intended to run behind an
// mTLS sidecar proxy (see deploy/mtls-sidecar/envoy.yaml).
//
// Usage:
//
//	UDM_BRIDGE_AUTH_TOKEN=... udm-bridge -listen 127.0.0.1:3868 \
//	           -gmlc 127.0.0.1:8080 -udm http2://udm.example.net \
//	           -hss subscribers.json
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
	"net/netip"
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
	listen := flag.String("listen", "127.0.0.1:3868", "Diameter listen address (TCP, loopback only by default)")
	gmlcAddr := flag.String("gmlc", "127.0.0.1:8080", "GMLC HTTP API listen address (loopback only by default)")
	allowNonLoopback := flag.Bool("allow-non-loopback", false, "explicitly allow binding listeners to non-loopback addresses (UNSAFE without external mTLS)")
	authToken := flag.String("auth-token", os.Getenv("UDM_BRIDGE_AUTH_TOKEN"), "Bearer token required for GMLC HTTP endpoints (or set UDM_BRIDGE_AUTH_TOKEN)")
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

	if err := validateBindAddr(*listen, *allowNonLoopback); err != nil {
		log.Fatalf("invalid -listen address: %v", err)
	}
	if err := validateBindAddr(*gmlcAddr, *allowNonLoopback); err != nil {
		log.Fatalf("invalid -gmlc address: %v", err)
	}
	if *allowNonLoopback {
		log.Printf("udm-bridge: WARNING -allow-non-loopback is enabled; ensure an mTLS proxy protects all exposed ports")
	}
	if *authToken == "" {
		log.Printf("udm-bridge: WARNING no auth token configured (-auth-token or UDM_BRIDGE_AUTH_TOKEN); all GMLC HTTP requests will fail closed with 401")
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

	// GMLC northbound (authenticated with constant-time Bearer token middleware).
	mux := newGMLCMux(client, *authToken)
	srv := &http.Server{Addr: *gmlcAddr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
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

// validateBindAddr ensures addr is a valid host:port and resolves to a loopback
// interface unless allowNonLoopback is explicitly enabled.
func validateBindAddr(addr string, allowNonLoopback bool) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("malformed bind address %q: %w", addr, err)
	}
	if port == "" {
		return fmt.Errorf("missing port in bind address %q", addr)
	}
	if allowNonLoopback {
		return nil
	}
	if host == "" {
		return fmt.Errorf("refusing wildcard bind address %q without -allow-non-loopback", addr)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing non-loopback bind address %q without -allow-non-loopback", addr)
	}
	return nil
}

// newGMLCMux builds the GMLC HTTP router with constant-time Bearer token
// authentication around SubscriberHandler and VectorHandler.
func newGMLCMux(client udm.Client, authToken string) http.Handler {
	gm := api.NewGMLCServer(client)
	mux := http.NewServeMux()
	mux.Handle("GET /v1/subscriber/{imsi}", api.RequireBearerToken(authToken, http.HandlerFunc(gm.SubscriberHandler)))
	mux.Handle("GET /v1/vectors/{imsi}", api.RequireBearerToken(authToken, http.HandlerFunc(gm.VectorHandler)))
	return mux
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
