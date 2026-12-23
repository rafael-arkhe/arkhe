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

func newTestDiameterFrame(t *testing.T, imsi string) []byte {
	t.Helper()
	// destRealm com 12 bytes (múltiplo de 4) evita padding NUL final que ShmRing.SlotPayload remove.
	msg := diameter.NewUpdateLocationRequest(imsi, "mme.arkhe.br", "arkhe.br", "hss.arkhe.br", 1, 1)
	raw, err := msg.Encode()
	if err != nil {
		t.Fatalf("falha ao codificar frame Diameter: %v", err)
	}
	return raw
}

func newTestNRFServer(t *testing.T) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok-test",
			"expires_in":   3600,
		})
	}))
	t.Cleanup(ts.Close)
	return ts
}

func TestSLgHandlerIdleDoesNotBurnQuotaOrCPU(t *testing.T) {
	r, err := ring.OpenShmRing("test-slg-idle-"+t.Name(), true)
	if err != nil {
		t.Fatalf("OpenShmRing: %v", err)
	}
	defer r.Close()

	daemon := hss.NewHSSStateDaemon(100, 0.8)
	handler := NewSLgHandler(daemon, nil, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.ProcessRingBuffer(ctx, r)
	}()

	time.Sleep(50 * time.Millisecond)

	cancelStart := time.Now()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("ProcessRingBuffer não encerrou após cancelamento do contexto")
	}
	if elapsed := time.Since(cancelStart); elapsed > 100*time.Millisecond {
		t.Errorf("cancelamento demorou %v, esperado retorno imediato", elapsed)
	}

	if got := daemon.Admitted(); got != 0 {
		t.Fatalf("Admitted em idle: got %d, want 0", got)
	}
	if got := daemon.Rejected(); got != 0 {
		t.Fatalf("Rejected em idle: got %d, want 0", got)
	}
	if got := daemon.CurrentLoad(); got != 0 {
		t.Fatalf("CurrentLoad em idle: got %v, want 0", got)
	}
	if got := daemon.CurrentIntegrity(); got != 1.0 {
		t.Fatalf("CurrentIntegrity em idle: got %v, want 1.0", got)
	}
}

func TestSLgHandlerProcessesFrameEndToEnd(t *testing.T) {
	nrf := newTestNRFServer(t)

	var udmCalls atomic.Int32
	udm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		udmCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"gpsis": []string{"msisdn-5511999990001"},
		})
	}))
	defer udm.Close()

	var amfCalls atomic.Int32
	amfDone := make(chan struct{}, 1)
	amf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		amfCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"locationInfo": map[string]any{
				"cellId": "724-05-4242",
			},
		})
		select {
		case amfDone <- struct{}{}:
		default:
		}
	}))
	defer amf.Close()

	nrfClient := sbi.NewNrfClient(nrf.URL, "nf-1", "gmlc", "secret")
	udmClient := sbi.NewNudmSDMClient(udm.URL, nrfClient)
	amfClient := sbi.NewNamfLocationClient(amf.URL, nrfClient)

	daemon := hss.NewHSSStateDaemon(100, 0.8)
	r, err := ring.OpenShmRing("/test-"+t.Name(), true)
	if err != nil {
		t.Fatalf("OpenShmRing: %v", err)
	}
	defer r.Close()

	h := NewSLgHandler(daemon, udmClient, amfClient)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ProcessRingBuffer(ctx, r)
	}()

	time.Sleep(20 * time.Millisecond)

	frame := newTestDiameterFrame(t, "001010000000001")
	if err := r.ProducerWrite(frame); err != nil {
		cancel()
		<-done
		t.Fatalf("ProducerWrite: %v", err)
	}

	select {
	case <-amfDone:
	case <-time.After(500 * time.Millisecond):
		cancel()
		<-done
		t.Fatal("timeout aguardando processamento do frame SLg via UDM/AMF")
	}

	cancel()
	<-done

	if got := udmCalls.Load(); got != 1 {
		t.Errorf("udmCalls = %d, esperado 1", got)
	}
	if got := amfCalls.Load(); got != 1 {
		t.Errorf("amfCalls = %d, esperado 1", got)
	}
	if got := daemon.Admitted(); got < 1 {
		t.Errorf("daemon.Admitted() = %d, esperado >= 1", got)
	}
}

func TestSLgHandlerFrameTimeoutCancelsSlowSBI(t *testing.T) {
	r, err := ring.OpenShmRing("test-slg-timeout-"+t.Name(), true)
	if err != nil {
		t.Fatalf("OpenShmRing: %v", err)
	}
	defer r.Close()

	var udmCanceled atomic.Bool
	nrfSrv := newTestNRFServer(t)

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

	if err := r.ProducerWrite(newTestDiameterFrame(t, "001010000000001")); err != nil {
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

func TestSLgHandlerEnforcesFrameTimeoutWithConfig(t *testing.T) {
	nrf := newTestNRFServer(t)

	reqCancelled := make(chan time.Duration, 1)
	udm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		select {
		case <-r.Context().Done():
			select {
			case reqCancelled <- time.Since(start):
			default:
			}
		case <-time.After(500 * time.Millisecond):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer udm.Close()

	nrfClient := sbi.NewNrfClient(nrf.URL, "nf-1", "gmlc", "secret")
	udmClient := sbi.NewNudmSDMClient(udm.URL, nrfClient)
	amfClient := sbi.NewNamfLocationClient(udm.URL, nrfClient)

	daemon := hss.NewHSSStateDaemon(100, 0.8)
	r, err := ring.OpenShmRing("/test-"+t.Name(), true)
	if err != nil {
		t.Fatalf("OpenShmRing: %v", err)
	}
	defer r.Close()

	cfg := SLgHandlerConfig{
		FrameTimeout: 20 * time.Millisecond,
	}
	h := NewSLgHandlerWithConfig(daemon, udmClient, amfClient, cfg)

	if err := r.ProducerWrite(newTestDiameterFrame(t, "001010000000002")); err != nil {
		t.Fatalf("ProducerWrite: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ProcessRingBuffer(ctx, r)
	}()

	select {
	case elapsed := <-reqCancelled:
		if elapsed > 200*time.Millisecond {
			t.Errorf("chamada SBI demorou %v para cancelar, esperado ~%v", elapsed, cfg.FrameTimeout)
		}
	case <-time.After(400 * time.Millisecond):
		cancel()
		<-done
		t.Fatal("timeout: contexto da chamada SBI não foi cancelado por FrameTimeout")
	}

	cancel()
	<-done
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

func TestSLgHandlerShedsLoadWhenQuotaExceeded(t *testing.T) {
	// maxTPS=1 com throttleRatio=0.5 rejeita já na primeira chamada (taxa 1.0 > 0.5).
	daemon := hss.NewHSSStateDaemon(1, 0.5)
	r, err := ring.OpenShmRing("/test-"+t.Name(), true)
	if err != nil {
		t.Fatalf("OpenShmRing: %v", err)
	}
	defer r.Close()

	if err := r.ProducerWrite(newTestDiameterFrame(t, "001010000000003")); err != nil {
		t.Fatalf("ProducerWrite: %v", err)
	}

	h := NewSLgHandler(daemon, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ProcessRingBuffer(ctx, r)
	}()

	deadline := time.Now().Add(200 * time.Millisecond)
	for daemon.Rejected() == 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}

	cancel()
	<-done

	if got := daemon.Rejected(); got != 1 {
		t.Errorf("daemon.Rejected() = %d, esperado 1", got)
	}
	if got := daemon.Admitted(); got != 0 {
		t.Errorf("daemon.Admitted() = %d, esperado 0", got)
	}
	if got := r.Len(); got != 0 {
		t.Errorf("r.Len() = %d após descarte por cota, esperado 0 (slot liberado)", got)
	}
}
