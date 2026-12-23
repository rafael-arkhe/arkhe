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
	daemon := hss.NewHSSStateDaemon(100, 0.8)
	r, err := ring.OpenShmRing("/test-"+t.Name(), true)
	if err != nil {
		t.Fatalf("OpenShmRing: %v", err)
	}
	defer r.Close()

	h := NewSLgHandler(daemon, nil, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ProcessRingBuffer(ctx, r)
	}()

	time.Sleep(80 * time.Millisecond)

	cancelStart := time.Now()
	cancel()
	select {
	case <-done:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("ProcessRingBuffer não encerrou prontamente após cancelamento do contexto")
	}
	if elapsed := time.Since(cancelStart); elapsed > 100*time.Millisecond {
		t.Errorf("cancelamento demorou %v, esperado retorno imediato", elapsed)
	}

	// Guardrail 1a: anel vazio nunca pode consumir cota do HSSStateDaemon.
	if got := daemon.Admitted(); got != 0 {
		t.Errorf("daemon.Admitted() = %d em anel vazio, esperado 0 (AllowRequest chamado antes de Acquire)", got)
	}
	if got := daemon.Rejected(); got != 0 {
		t.Errorf("daemon.Rejected() = %d em anel vazio, esperado 0", got)
	}
	if got := daemon.CurrentLoad(); got != 0 {
		t.Errorf("daemon.CurrentLoad() = %v em anel vazio, esperado 0", got)
	}
	if got := daemon.CurrentIntegrity(); got != 1.0 {
		t.Errorf("daemon.CurrentIntegrity() = %v em anel vazio, esperado 1.0", got)
	}

	// Guardrail 1b: backoff exponencial (1 ms -> 10 ms) deve limitar sondagens em ~80 ms (~10-12).
	// Em busy-spin sem backoff, idlePolls dispararia para milhares/milhões.
	polls := h.idlePolls.Load()
	if polls < 3 || polls > 35 {
		t.Errorf("idlePolls = %d em 80 ms, esperado dentro de [3, 35] com backoff exponencial 1ms->10ms", polls)
	}
	if got := time.Duration(h.lastBackoff.Load()); got != DefaultIdleMaxBackoff {
		t.Errorf("lastBackoff = %v após 80 ms ocioso, esperado teto %v", got, DefaultIdleMaxBackoff)
	}
}

func TestSLgHandlerProcessesFrameAndResetsBackoff(t *testing.T) {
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

	// Aguarda o backoff atingir o teto ocioso antes de publicar o frame.
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Duration(h.lastBackoff.Load()) < DefaultIdleMaxBackoff && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if got := time.Duration(h.lastBackoff.Load()); got != DefaultIdleMaxBackoff {
		cancel()
		<-done
		t.Fatalf("backoff não atingiu %v enquanto ocioso; atual=%v", DefaultIdleMaxBackoff, got)
	}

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

	// O backoff deve ter sido resetado para DefaultIdleMinBackoff ao processar o frame.
	if got := time.Duration(h.lastBackoff.Load()); got != DefaultIdleMinBackoff {
		t.Errorf("lastBackoff após processar frame = %v, esperado reset para %v", got, DefaultIdleMinBackoff)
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

func TestSLgHandlerEnforcesFrameTimeout(t *testing.T) {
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
		IdleMinBackoff: DefaultIdleMinBackoff,
		IdleMaxBackoff: DefaultIdleMaxBackoff,
		FrameTimeout:   20 * time.Millisecond,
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
