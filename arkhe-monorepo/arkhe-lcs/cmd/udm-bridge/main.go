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
	"encoding/json"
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
	"arkhe-lcs/internal/udm"
)

const (
	// DefaultReadHeaderTimeout limita o tempo de leitura de cabeçalhos HTTP (mitiga Slowloris).
	DefaultReadHeaderTimeout = api.DefaultGMLCReadHeaderTimeout
	// DefaultReadTimeout limita o tempo total de leitura da requisição HTTP.
	DefaultReadTimeout = api.DefaultGMLCReadTimeout
	// DefaultWriteTimeout limita o tempo de escrita da resposta HTTP.
	DefaultWriteTimeout = api.DefaultGMLCWriteTimeout
	// DefaultIdleTimeout limita o tempo de conexões keep-alive ociosas.
	DefaultIdleTimeout = api.DefaultGMLCIdleTimeout
	// DefaultShutdownTimeout define o prazo máximo para encerramento gracioso do servidor HTTP.
	DefaultShutdownTimeout = api.DefaultGMLCShutdownTimeout
	// DefaultStatsInterval define o intervalo padrão de relatório de TPS e throttle.
	DefaultStatsInterval = 5 * time.Second
)

// GMLCServerConfig define os limites de tempo e ciclo de vida do servidor HTTP GMLC do udm-bridge.
type GMLCServerConfig struct {
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	ShutdownTimeout   time.Duration
	StatsInterval     time.Duration
}

// DefaultGMLCServerConfig retorna a configuração padrão endurecida do udm-bridge,
// reutilizando o contrato compartilhado de api.DefaultGMLCServerConfig().
func DefaultGMLCServerConfig() GMLCServerConfig {
	shared := api.DefaultGMLCServerConfig()
	return GMLCServerConfig{
		ReadHeaderTimeout: shared.ReadHeaderTimeout,
		ReadTimeout:       shared.ReadTimeout,
		WriteTimeout:      shared.WriteTimeout,
		IdleTimeout:       shared.IdleTimeout,
		ShutdownTimeout:   shared.ShutdownTimeout,
		StatsInterval:     DefaultStatsInterval,
	}
}

func (c GMLCServerConfig) withDefaults() GMLCServerConfig {
	cfg := DefaultGMLCServerConfig()
	if c.ReadHeaderTimeout > 0 {
		cfg.ReadHeaderTimeout = c.ReadHeaderTimeout
	}
	if c.ReadTimeout > 0 {
		cfg.ReadTimeout = c.ReadTimeout
	}
	if c.WriteTimeout > 0 {
		cfg.WriteTimeout = c.WriteTimeout
	}
	if c.IdleTimeout > 0 {
		cfg.IdleTimeout = c.IdleTimeout
	}
	if c.ShutdownTimeout > 0 {
		cfg.ShutdownTimeout = c.ShutdownTimeout
	}
	if c.StatsInterval > 0 {
		cfg.StatsInterval = c.StatsInterval
	}
	return cfg
}

type serverShutdowner interface {
	Shutdown(ctx context.Context) error
}

// newGMLCServer constrói o servidor HTTP GMLC com timeouts endurecidos,
// delegando ao contrato compartilhado (api.GMLCServerConfig).NewHTTPServer.
func newGMLCServer(addr string, handler http.Handler, cfg GMLCServerConfig) *http.Server {
	effective := cfg.withDefaults()
	return api.GMLCServerConfig{
		ReadHeaderTimeout: effective.ReadHeaderTimeout,
		ReadTimeout:       effective.ReadTimeout,
		WriteTimeout:      effective.WriteTimeout,
		IdleTimeout:       effective.IdleTimeout,
		ShutdownTimeout:   effective.ShutdownTimeout,
	}.NewHTTPServer(addr, handler)
}

// runStatsReporter executa o relatório periódico de métricas até o cancelamento de ctx.
func runStatsReporter(ctx context.Context, interval time.Duration, report func()) {
	if ctx.Err() != nil {
		return
	}
	if interval <= 0 {
		interval = DefaultStatsInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if report != nil {
				report()
			}
		}
	}
}

// shutdownServer encerra o servidor HTTP aplicando prazo limitado.
func shutdownServer(srv serverShutdowner, timeout time.Duration) error {
	if srv == nil {
		return nil
	}
	if timeout <= 0 {
		timeout = DefaultShutdownTimeout
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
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

	// Diameter server for the DRA/AMF leg (binds loopback behind mTLS sidecar).
	handler := diamserver.NewHandler(client, rb, *capacity, "arkhe-lcs.udm", "arkhe")
	handler.SetPeerAuth(nil, false)
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		log.Printf("udm-bridge: Diameter server on %s", ln.Addr())
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handler.Serve(conn)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// GMLC northbound (authenticated with constant-time Bearer token middleware).
	cfg := DefaultGMLCServerConfig()
	mux := newGMLCMux(client, *authToken)
	srv := newGMLCServer(*gmlcAddr, mux, cfg)
	go func() {
		log.Printf("udm-bridge: GMLC API on %s", *gmlcAddr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("gmlc: %v", err)
		}
	}()

	// Tick reporting TPS / throttle.
	statsDone := make(chan struct{})
	go func() {
		defer close(statsDone)
		runStatsReporter(ctx, cfg.StatsInterval, func() {
			log.Printf("udm-bridge: served=%d throttle=%.2f", handler.Served(), handler.ThrottleFactor())
		})
	}()

	<-ctx.Done()
	<-statsDone
	if err := shutdownServer(srv, cfg.ShutdownTimeout); err != nil {
		log.Printf("udm-bridge: erro ao encerrar servidor GMLC: %v", err)
	}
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
	mux.Handle("GET /v1/subscriber/{imsi}", api.BearerAuthMiddleware(authToken, http.HandlerFunc(gm.SubscriberHandler)))
	mux.Handle("GET /v1/vectors/{imsi}", api.BearerAuthMiddleware(authToken, http.HandlerFunc(gm.VectorHandler)))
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
