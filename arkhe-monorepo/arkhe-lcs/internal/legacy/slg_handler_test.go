package legacy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"arkhe-lcs/internal/hss"
	"arkhe-lcs/internal/ring"
	"arkhe-lcs/internal/sbi"
	"arkhe-lcs/pkg/diameter"
)

func TestSLgHandlerIdleDoesNotBurnQuotaOrCPU(t *testing.T) {
	r, err := ring.OpenShmRing("test-slg-idle-"+t.Name(), true)
	if err != nil {
		t.Fatalf("OpenShmRing: %v", err)
	}
	defer r.Close()

	daemon := hss.NewHSSStateDaemon(100, 0.8)
	handler := NewSLgHandler(daemon, nil, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.ProcessRingBuffer(ctx, r)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("ProcessRingBuffer não encerrou após cancelamento do contexto")
	}

	if got := daemon.Admitted(); got != 0 {
		t.Fatalf("Admitted em idle: got %d, want 0", got)
	}
	if got := daemon.Rejected(); got != 0 {
		t.Fatalf("Rejected em idle: got %d, want 0", got)
	}
	if got := daemon.CurrentIntegrity(); got != 1.0 {
		t.Fatalf("CurrentIntegrity em idle: got %v, want 1.0", got)
	}
}

func TestSLgHandlerFrameTimeoutCancelsSlowSBI(t *testing.T) {
	r, err := ring.OpenShmRing("test-slg-timeout-"+t.Name(), true)
	if err != nil {
		t.Fatalf("OpenShmRing: %v", err)
	}
	defer r.Close()

	var udmCanceled atomic.Bool
	nrfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok-test",
			"expires_in":   3600,
		})
	}))
	defer nrfSrv.Close()

	udmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		select {
		case <-req.Context().Done():
			udmCanceled.Store(true)
		case <-time.After(500 * time.Millisecond):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer udmSrv.Close()

	nrfClient := sbi.NewNrfClient(nrfSrv.URL, "nf-test", "gmlc", "secret")
	udmClient := sbi.NewNudmSDMClient(udmSrv.URL, nrfClient)
	amfClient := sbi.NewNamfLocationClient(udmSrv.URL, nrfClient)

	daemon := hss.NewHSSStateDaemon(100, 0.8)
	handler := NewSLgHandler(daemon, udmClient, amfClient, WithFrameTimeout(25*time.Millisecond))

	msg := diameter.NewUpdateLocationRequest("001010000000001", "mme.local", "local", "hss.loca", 1, 1)
	frame, err := msg.Encode()
	if err != nil {
		t.Fatalf("Encode Diameter frame: %v", err)
	}
	if err := r.ProducerWrite(frame); err != nil {
		t.Fatalf("ProducerWrite: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.ProcessRingBuffer(ctx, r)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("ProcessRingBuffer ficou bloqueado em chamada SBI lenta")
	}

	if got := daemon.Admitted(); got != 1 {
		t.Fatalf("Admitted: got %d, want 1", got)
	}
	if got := daemon.Rejected(); got != 0 {
		t.Fatalf("Rejected: got %d, want 0", got)
	}
	if got := r.Len(); got != 0 {
		t.Fatalf("slot não foi liberado após timeout de frame: Len=%d", got)
	}
	if !udmCanceled.Load() {
		t.Fatalf("esperava cancelamento da requisição UDM pelo frameCtx")
	}
}

func TestSLgHandlerThrottleBackoffDoesNotSpin(t *testing.T) {
	r, err := ring.OpenShmRing("test-slg-throttle-"+t.Name(), true)
	if err != nil {
		t.Fatalf("OpenShmRing: %v", err)
	}
	defer r.Close()

	// Capacidade 1 TPS com ratio 0.5 => primeira chamada já excede o limiar (rate 1.0 > 0.5).
	daemon := hss.NewHSSStateDaemon(1, 0.5)
	handler := NewSLgHandler(daemon, nil, nil, WithThrottleBackoff(30*time.Millisecond))

	for i := 0; i < 4; i++ {
		if err := r.ProducerWrite([]byte("invalid-frame")); err != nil {
			t.Fatalf("ProducerWrite %d: %v", i, err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.ProcessRingBuffer(ctx, r)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("ProcessRingBuffer não encerrou sob throttle backoff")
	}

	if got := daemon.Rejected(); got == 0 || got > 3 {
		t.Fatalf("esperava poucas rejeições com backoff de 30ms em janela de 50ms, got %d", got)
	}
}
