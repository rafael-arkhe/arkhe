package sbi

import (
	"io"
	"net/http"
	"time"
)

const (
	sbiMaxIdleConns        = 128
	sbiMaxIdleConnsPerHost = 64
	sbiIdleConnTimeout     = 90 * time.Second
	sbiMaxDrainBytes       = 4096
)

// newSBITransport clona http.DefaultTransport com parâmetros de pool e mTLS
// adequados para chamadas SBI 5G de baixa latência sobre HTTP/2 e keep-alive.
func newSBITransport() *http.Transport {
	var tr *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok && dt != nil {
		tr = dt.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.TLSClientConfig = GetTLSConfig()
	tr.MaxIdleConns = sbiMaxIdleConns
	tr.MaxIdleConnsPerHost = sbiMaxIdleConnsPerHost
	tr.IdleConnTimeout = sbiIdleConnTimeout
	tr.ForceAttemptHTTP2 = true
	return tr
}

// drainAndClose drena de forma limitada o corpo da resposta antes de fechá-lo,
// permitindo o reuso de conexões keep-alive sem risco de leitura ilimitada.
func drainAndClose(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(body, sbiMaxDrainBytes))
	_ = body.Close()
}

// cachedToken representa um token OAuth2 em cache para um escopo específico.
type cachedToken struct {
	accessToken string
	expiresAt   time.Time
}

func (t cachedToken) valid(now time.Time) bool {
	return t.accessToken != "" && now.Before(t.expiresAt)
}

// tokenFlight deduplica renovações concorrentes de token para um mesmo escopo
// sem manter o mutex bloqueado durante operações de I/O HTTP.
type tokenFlight struct {
	done  chan struct{}
	token string
	err   error
}
