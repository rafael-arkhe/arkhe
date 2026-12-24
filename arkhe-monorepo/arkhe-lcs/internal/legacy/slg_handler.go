// Package legacy implements the 4G legacy interworking (IWF) leg of the
// ARKHE-LCS pipeline.
//
// Fix N2: Diameter (4G) and SBI (5G) are no longer treated as the same flow.
// The SLgHandler consumes only Diameter SLg frames produced by the C DRA (over
// the ring buffer), translates the carried identity, and reuses the same 5G
// SBI clients for UDM/AMF. Responses are written back to the ring for the
// C DRA to return to the MME.
package legacy

import (
	"context"
	"log"
	"strings"
	"time"

	"arkhe-lcs/internal/hss"
	"arkhe-lcs/internal/ring"
	"arkhe-lcs/internal/sbi"
	"arkhe-lcs/internal/subid"
	"arkhe-lcs/pkg/diameter"
)

const (
	// DefaultFrameTimeout define o prazo máximo por frame nas chamadas SBI
	// (DeconcealSUCI, GetAMData e ProvidePositioningInfo).
	DefaultFrameTimeout = 5 * time.Second

	// ThrottleBackoff define o intervalo de espera cancelável aplicado quando
	// o HSSStateDaemon recusa um frame sob sobrecarga.
	ThrottleBackoff = 5 * time.Millisecond

	// DefaultIdleMinBackoff e DefaultIdleMaxBackoff são mantidos por compatibilidade
	// com SLgHandlerConfig; o consumidor bloqueia em ShmRing.WaitAcquire sem polling ocioso.
	DefaultIdleMinBackoff = 1 * time.Millisecond
	DefaultIdleMaxBackoff = 10 * time.Millisecond
)

// SLgHandlerConfig define os parâmetros de temporização do SLgHandler.
type SLgHandlerConfig struct {
	IdleMinBackoff  time.Duration
	IdleMaxBackoff  time.Duration
	FrameTimeout    time.Duration
	ThrottleBackoff time.Duration
}

// DefaultSLgHandlerConfig retorna a configuração padrão de temporização do SLgHandler.
func DefaultSLgHandlerConfig() SLgHandlerConfig {
	return SLgHandlerConfig{
		IdleMinBackoff:  DefaultIdleMinBackoff,
		IdleMaxBackoff:  DefaultIdleMaxBackoff,
		FrameTimeout:    DefaultFrameTimeout,
		ThrottleBackoff: ThrottleBackoff,
	}
}

// SLgOption configura parâmetros opcionais do SLgHandler.
type SLgOption func(*SLgHandler)

// WithFrameTimeout define o deadline aplicado por frame nas chamadas SBI.
func WithFrameTimeout(d time.Duration) SLgOption {
	return func(h *SLgHandler) {
		if d > 0 {
			h.frameTimeout = d
		}
	}
}

// WithThrottleBackoff define o tempo de recuo cancelável sob throttle.
func WithThrottleBackoff(d time.Duration) SLgOption {
	return func(h *SLgHandler) {
		if d > 0 {
			h.throttleBackoff = d
		}
	}
}

// SLgHandler processes Diameter SLg messages from the 4G MME leg.
type SLgHandler struct {
	daemon          *hss.HSSStateDaemon
	udmClient       *sbi.NudmSDMClient
	amfClient       *sbi.NamfLocationClient
	frameTimeout    time.Duration
	throttleBackoff time.Duration
}

// NewSLgHandler returns a handler for the legacy SLg flow.
func NewSLgHandler(d *hss.HSSStateDaemon, udm *sbi.NudmSDMClient, amf *sbi.NamfLocationClient, opts ...SLgOption) *SLgHandler {
	return NewSLgHandlerWithConfig(d, udm, amf, DefaultSLgHandlerConfig(), opts...)
}

// NewSLgHandlerWithConfig retorna um handler para o fluxo legado SLg com configuração explícita de temporização.
func NewSLgHandlerWithConfig(d *hss.HSSStateDaemon, udm *sbi.NudmSDMClient, amf *sbi.NamfLocationClient, cfg SLgHandlerConfig, opts ...SLgOption) *SLgHandler {
	frameTimeout := cfg.FrameTimeout
	if frameTimeout <= 0 {
		frameTimeout = DefaultFrameTimeout
	}
	throttleBackoff := cfg.ThrottleBackoff
	if throttleBackoff <= 0 {
		throttleBackoff = ThrottleBackoff
	}
	h := &SLgHandler{
		daemon:          d,
		udmClient:       udm,
		amfClient:       amf,
		frameTimeout:    frameTimeout,
		throttleBackoff: throttleBackoff,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(h)
		}
	}
	return h
}

func (h *SLgHandler) effectiveFrameTimeout() time.Duration {
	if h.frameTimeout > 0 {
		return h.frameTimeout
	}
	return DefaultFrameTimeout
}

func (h *SLgHandler) effectiveThrottleBackoff() time.Duration {
	if h.throttleBackoff > 0 {
		return h.throttleBackoff
	}
	return ThrottleBackoff
}

// ProcessRingBuffer consumes Diameter SLg frames from the shared ring until ctx
// is cancelled.
func (h *SLgHandler) ProcessRingBuffer(ctx context.Context, r *ring.ShmRing) {
	if r == nil {
		return
	}

	for {
		slot, release, err := r.WaitAcquire(ctx)
		if err != nil {
			return
		}

		payload := r.SlotPayload(slot)
		if payload == nil {
			release()
			continue
		}

		if h.daemon != nil && !h.daemon.AllowRequest() {
			release()
			timer := time.NewTimer(h.effectiveThrottleBackoff())
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}

		h.processFrame(ctx, r, payload, release)
	}
}

func (h *SLgHandler) processFrame(ctx context.Context, r *ring.ShmRing, payload []byte, release func()) {
	defer release()

	// Extract IMSI/SUCI from the Diameter payload.
	rawIdentity, err := diameter.ParseIMSI(payload)
	if err != nil {
		log.Printf("SLg: parser Diameter falhou: %v", err)
		return
	}

	frameCtx, cancel := context.WithTimeout(ctx, h.effectiveFrameTimeout())
	defer cancel()

	var supi string
	if strings.HasPrefix(rawIdentity, "suci-") {
		if err := subid.ValidateSUCI(rawIdentity); err != nil {
			log.Printf("SLg: SUCI invalido: %v", err)
			return
		}
		s, err := h.udmClient.DeconcealSUCI(frameCtx, rawIdentity)
		if err != nil {
			log.Printf("SLg: deconceal SUCI falhou: %v", err)
			return
		}
		supi = s
	} else {
		supi = rawIdentity
	}

	supi, err = subid.NormalizeSUPI(supi)
	if err != nil {
		log.Printf("SLg: SUPI invalido: %v", err)
		return
	}

	// Reuse the 5G SBI clients for UDM and AMF.
	_, err = h.udmClient.GetAMData(frameCtx, supi, nil)
	if err != nil {
		log.Printf("SLg: UDM falhou: %v", err)
		return
	}

	locResp, err := h.amfClient.ProvidePositioningInfo(frameCtx, supi)
	if err != nil {
		log.Printf("SLg: AMF falhou: %v", err)
		return
	}

	log.Printf("SLg: LOCALIZADO SUPI=%s, CellID=%s", supi, locResp.LocationInfo.CellId)

	// Response path: write the SLg answer back to the ring for the
	// C DRA to relay to the MME (SAI).
	_ = r.ProducerWrite([]byte("slg-answer:" + supi + ":" + locResp.LocationInfo.CellId))
}
