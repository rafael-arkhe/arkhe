// Package sbi implements the 5G Service-Based Interface (SBI) clients used by
// the ARKHE-LCS GMLC over HTTP/2 + mTLS: NRF OAuth2 (TS 29.510), UDM
// (TS 29.503) and AMF NAmf_Location (TS 29.518).
package sbi

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
)

// PqcTransitionDeadlineUTC define o prazo-limite UTC da janela de transição híbrida pós-2027.
const PqcTransitionDeadlineUTC = "2028-01-01T00:00:00Z"

// PqcTLSMode define o modo de negociação KEM pós-quântica em TLS 1.3 / mTLS.
type PqcTLSMode string

const (
	// PqcHybridTransition prioriza X25519MLKEM768 em TLS 1.3 mantendo fallback clássico
	// controlado para interoperabilidade até 2028-01-01T00:00:00Z.
	PqcHybridTransition PqcTLSMode = "pqc_hybrid_transition"
	// PqcStrict exige exclusivamente TLS 1.3 + X25519MLKEM768 e falha fechado se o grupo
	// híbrido for desabilitado ou ausente no peer.
	PqcStrict PqcTLSMode = "pqc_strict"
)

// PqcTLSProfile representa o contrato de perfil TLS/mTLS PQC híbrido para clientes e servidores SBI.
type PqcTLSProfile struct {
	Mode                  PqcTLSMode
	HybridKEMEnabled      bool
	TransitionDeadlineUTC string
}

// DefaultPqcTLSProfile retorna o perfil padrão de transição controlada até 2028-01-01T00:00:00Z.
func DefaultPqcTLSProfile() PqcTLSProfile {
	return PqcTLSProfile{
		Mode:                  PqcHybridTransition,
		HybridKEMEnabled:      true,
		TransitionDeadlineUTC: PqcTransitionDeadlineUTC,
	}
}

// StrictPqcTLSProfile retorna o perfil estrito (pqc_strict) exigindo exclusivamente X25519MLKEM768.
func StrictPqcTLSProfile() PqcTLSProfile {
	return PqcTLSProfile{
		Mode:                  PqcStrict,
		HybridKEMEnabled:      true,
		TransitionDeadlineUTC: PqcTransitionDeadlineUTC,
	}
}

// ParsePqcTLSMode valida e converte uma string canônica de modo PQC TLS.
func ParsePqcTLSMode(raw string) (PqcTLSMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(PqcHybridTransition), "hybrid_transition", "transition":
		return PqcHybridTransition, nil
	case string(PqcStrict), "strict":
		return PqcStrict, nil
	default:
		return "", fmt.Errorf("sbi: modo PQC TLS inválido %q (esperado %q ou %q)", raw, PqcHybridTransition, PqcStrict)
	}
}

// Validate valida as invariantes fail-closed do perfil PQC TLS/mTLS.
func (p PqcTLSProfile) Validate() error {
	switch p.Mode {
	case PqcHybridTransition:
		return nil
	case PqcStrict:
		if !p.HybridKEMEnabled {
			return errors.New("sbi: FAIL_CLOSED: grupo KEM híbrido X25519MLKEM768 não pode ser desabilitado em modo pqc_strict")
		}
		return nil
	default:
		return fmt.Errorf("sbi: modo PQC TLS desconhecido %q", p.Mode)
	}
}

// CurvePreferences retorna a lista ordenada de grupos de troca de chave TLS 1.3 para o perfil.
func (p PqcTLSProfile) CurvePreferences() ([]tls.CurveID, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if p.Mode == PqcStrict {
		return []tls.CurveID{tls.X25519MLKEM768}, nil
	}
	if p.HybridKEMEnabled {
		return []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}, nil
	}
	return []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}, nil
}

// Apply aplica TLS 1.3 mínimo e a preferência de grupos KEM híbridos ao *tls.Config.
func (p PqcTLSProfile) Apply(cfg *tls.Config) error {
	if cfg == nil {
		return errors.New("sbi: tls.Config nulo ao aplicar perfil PQC")
	}
	curves, err := p.CurvePreferences()
	if err != nil {
		return err
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.CurvePreferences = curves
	return nil
}

var (
	tlsOnce sync.Once
	tlsConf *tls.Config
	tlsErr  error
)

// GetTLSConfig returns the process-wide SBI client TLS configuration, with
// mTLS and the default PQC hybrid TLS 1.3 profile (X25519MLKEM768) applied.
func GetTLSConfig() *tls.Config {
	tlsOnce.Do(func() {
		cfg := &tls.Config{}
		_ = DefaultPqcTLSProfile().Apply(cfg)
		tlsConf = cfg
	})
	return tlsConf
}

// InitMTLS loads the client certificate, key and CA bundle and configures the
// process-wide SBI TLS config for mutual TLS with the default PQC hybrid profile
// (TLS 1.3 + X25519MLKEM768, transition window until 2028-01-01). It is idempotent;
// the first successful call wins.
func InitMTLS(certFile, keyFile, caFile string) error {
	var initErr error
	tlsOnce.Do(func() {
		if certFile == "" || keyFile == "" || caFile == "" {
			tlsErr = errors.New("sbi: cert/key/ca all required for mTLS")
			return
		}
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			tlsErr = fmt.Errorf("sbi: load keypair: %w", err)
			return
		}
		pool := x509.NewCertPool()
		pem, err := os.ReadFile(caFile)
		if err != nil {
			tlsErr = fmt.Errorf("sbi: read CA: %w", err)
			return
		}
		if !pool.AppendCertsFromPEM(pem) {
			tlsErr = errors.New("sbi: no CA certs appended")
			return
		}
		cfg := &tls.Config{
			Certificates: []tls.Certificate{cert},
			RootCAs:      pool,
		}
		if err := DefaultPqcTLSProfile().Apply(cfg); err != nil {
			tlsErr = err
			return
		}
		tlsConf = cfg
	})
	if tlsConf == nil {
		return tlsErr
	}
	return initErr
}

// ServerTLSConfig builds the server-side TLS config forcing HTTP/2 via ALPN,
// requiring mutual TLS client certificate verification against the configured
// 5G Core CA bundle, and enabling the default PQC hybrid TLS 1.3 profile
// (X25519MLKEM768 prioritized with controlled transition interoperability until 2028-01-01).
func ServerTLSConfig() (*tls.Config, error) {
	return ServerTLSConfigWithProfile(DefaultPqcTLSProfile())
}

// ServerTLSConfigWithProfile builds the server-side mTLS config enforcing an
// explicit PqcTLSProfile (pqc_hybrid_transition or pqc_strict).
func ServerTLSConfigWithProfile(profile PqcTLSProfile) (*tls.Config, error) {
	if err := profile.Validate(); err != nil {
		return nil, err
	}
	client := GetTLSConfig()
	if client == nil || len(client.Certificates) == 0 {
		return nil, errors.New("sbi: mTLS not initialized (no server certificate)")
	}
	if client.RootCAs == nil {
		return nil, errors.New("sbi: mTLS not initialized (no CA bundle)")
	}
	cfg := &tls.Config{
		Certificates: client.Certificates,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    client.RootCAs,
		NextProtos:   []string{"h2"},
	}
	if err := profile.Apply(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// resetTLS resets the process-wide TLS state for isolated unit tests.
func resetTLS() {
	tlsOnce = sync.Once{}
	tlsConf = nil
	tlsErr = nil
}
