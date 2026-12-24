package api

// gmlc.go implements the 5G SBI GMLC gateway (v0.7.0): a single
// POST /nlmf-lcs/v1/{ueContextId}/provide-location endpoint served over
// HTTP/2 + mTLS (fix N3), resolving SUCI via Nudm_UECM, checking the
// subscriber via Nudm_SDM, and requesting positioning via NAmf_Location.

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"arkhe-lcs/internal/hss"
	"arkhe-lcs/internal/lmf"
	"arkhe-lcs/internal/ring"
	"arkhe-lcs/internal/sbi"
	"arkhe-lcs/internal/sms"
	"arkhe-lcs/internal/subid"
)

const (
	// DefaultGMLCReadHeaderTimeout limita o tempo de leitura de cabeçalhos HTTP (mitiga Slowloris).
	DefaultGMLCReadHeaderTimeout = 5 * time.Second
	// DefaultGMLCReadTimeout limita o tempo total de leitura da requisição HTTP.
	DefaultGMLCReadTimeout = 15 * time.Second
	// DefaultGMLCWriteTimeout limita o tempo de escrita da resposta HTTP.
	DefaultGMLCWriteTimeout = 30 * time.Second
	// DefaultGMLCIdleTimeout limita o tempo de conexões keep-alive ociosas.
	DefaultGMLCIdleTimeout = 60 * time.Second
	// DefaultGMLCRequestTimeout define o prazo máximo para as chamadas SBI em ServeHTTP.
	DefaultGMLCRequestTimeout = 10 * time.Second
	// DefaultGMLCShutdownTimeout define o prazo máximo para encerramento graceful de servidores HTTP GMLC.
	DefaultGMLCShutdownTimeout = 10 * time.Second
	// MaxProvideLocationBodyBytes define o teto de bytes aceito no corpo JSON de provide-location.
	MaxProvideLocationBodyBytes int64 = 64 << 10
)

// GMLCServerConfig define o contrato compartilhado de limites de tempo,
// shutdown graceful e tamanho de payload para servidores HTTP do GMLC.
type GMLCServerConfig struct {
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	RequestTimeout    time.Duration
	ShutdownTimeout   time.Duration
	MaxBodyBytes      int64
}

// DefaultGMLCServerConfig retorna a configuração padrão endurecida do gateway GMLC.
func DefaultGMLCServerConfig() GMLCServerConfig {
	return GMLCServerConfig{
		ReadHeaderTimeout: DefaultGMLCReadHeaderTimeout,
		ReadTimeout:       DefaultGMLCReadTimeout,
		WriteTimeout:      DefaultGMLCWriteTimeout,
		IdleTimeout:       DefaultGMLCIdleTimeout,
		RequestTimeout:    DefaultGMLCRequestTimeout,
		ShutdownTimeout:   DefaultGMLCShutdownTimeout,
		MaxBodyBytes:      MaxProvideLocationBodyBytes,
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
	if c.RequestTimeout > 0 {
		cfg.RequestTimeout = c.RequestTimeout
	}
	if c.ShutdownTimeout > 0 {
		cfg.ShutdownTimeout = c.ShutdownTimeout
	}
	if c.MaxBodyBytes > 0 {
		cfg.MaxBodyBytes = c.MaxBodyBytes
	}
	return cfg
}

// NewHTTPServer constrói um *http.Server endurecido com os timeouts
// compartilhados de GMLCServerConfig (aplicando padrões para campos não positivos).
func (c GMLCServerConfig) NewHTTPServer(addr string, handler http.Handler) *http.Server {
	cfg := c.withDefaults()
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
	}
}

// GMLCGateway is the northbound SBI gateway.
type GMLCGateway struct {
	daemon    *hss.HSSStateDaemon
	lmf       *lmf.PositioningEngine
	smsRouter *sms.SMSRouter
	ring      *ring.ShmRing

	udmClient *sbi.NudmSDMClient
	amfClient *sbi.NamfLocationClient
	config    GMLCServerConfig
}

// NewGMLCGateway returns the GMLC gateway wired to the real UDM and AMF.
func NewGMLCGateway(
	d *hss.HSSStateDaemon,
	l *lmf.PositioningEngine,
	s *sms.SMSRouter,
	r *ring.ShmRing,
	udm *sbi.NudmSDMClient,
	amf *sbi.NamfLocationClient,
) *GMLCGateway {
	return &GMLCGateway{
		daemon:    d,
		lmf:       l,
		smsRouter: s,
		ring:      r,
		udmClient: udm,
		amfClient: amf,
		config:    DefaultGMLCServerConfig(),
	}
}

func (g *GMLCGateway) effectiveConfig() GMLCServerConfig {
	return g.config.withDefaults()
}

func (g *GMLCGateway) newTLSServer(addr string, tlsConfig *tls.Config) *http.Server {
	srv := g.effectiveConfig().NewHTTPServer(addr, g)
	srv.TLSConfig = tlsConfig
	return srv
}

// ServeTLS starts the HTTP/2 + mTLS server (N3).
func (g *GMLCGateway) ServeTLS(addr, certFile, keyFile string) error {
	tlsConfig, err := sbi.ServerTLSConfig()
	if err != nil {
		return err
	}
	server := g.newTLSServer(addr, tlsConfig)
	return server.ListenAndServeTLS(certFile, keyFile)
}

type provideLocationRequest struct {
	Supi         string `json:"supi"`
	LocationType string `json:"locationType"`
}

// ServeHTTP implements the single 5G SBI endpoint.
func (g *GMLCGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		http.Error(w, "Client certificate required", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	cfg := g.effectiveConfig()
	r.Body = http.MaxBytesReader(w, r.Body, cfg.MaxBodyBytes)

	var req provideLocationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}
	if req.Supi == "" {
		http.Error(w, "Missing supi", http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), cfg.RequestTimeout)
	defer cancel()

	// 1. Validate caller identifier and deconceal SUCI via Nudm_UECM when needed.
	supi := req.Supi
	if strings.HasPrefix(supi, "suci-") {
		if err := subid.ValidateSUCI(supi); err != nil {
			http.Error(w, "Invalid supi", http.StatusBadRequest)
			return
		}
		deconcealed, err := g.udmClient.DeconcealSUCI(ctx, supi)
		if err != nil {
			http.Error(w, fmt.Sprintf("Deconcealment failed: %v", err), http.StatusBadRequest)
			return
		}
		supi = deconcealed
	}

	normalizedSupi, err := subid.NormalizeSUPI(supi)
	if err != nil {
		http.Error(w, "Invalid supi", http.StatusBadRequest)
		return
	}
	supi = normalizedSupi

	// 2. Subscriber check via Nudm_SDM.
	amData, err := g.udmClient.GetAMData(ctx, supi, nil)
	if err != nil || amData == nil {
		http.Error(w, "UDM subscription check failed", http.StatusNotFound)
		return
	}

	// 3. Positioning via NAmf_Location.
	locResp, err := g.amfClient.ProvidePositioningInfo(ctx, supi)
	if err != nil {
		http.Error(w, fmt.Sprintf("AMF location failed: %v", err), http.StatusInternalServerError)
		return
	}

	// 4. Response with daemon health telemetry.
	resp := map[string]interface{}{
		"supi":      supi,
		"cellId":    locResp.LocationInfo.CellId,
		"tac":       locResp.LocationInfo.Tac,
		"plmnId":    locResp.LocationInfo.PlmnId,
		"age":       locResp.LocationInfo.Age,
		"ccdi":      g.daemon.CurrentLoad(),
		"integrity": g.daemon.CurrentIntegrity(),
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
