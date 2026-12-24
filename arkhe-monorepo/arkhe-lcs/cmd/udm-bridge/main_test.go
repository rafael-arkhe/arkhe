package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"arkhe-lcs/api"
	"arkhe-lcs/internal/diamserver"
	"arkhe-lcs/internal/hss"
	"arkhe-lcs/internal/ring"
	"arkhe-lcs/internal/udm"
)

func TestValidateBindAddr(t *testing.T) {
	tests := []struct {
		name             string
		addr             string
		allowNonLoopback bool
		wantErr          bool
	}{
		{"default_ipv4_loopback", "127.0.0.1:8080", false, false},
		{"ipv4_loopback_other", "127.0.0.2:3868", false, false},
		{"ipv6_loopback", "[::1]:8080", false, false},
		{"localhost", "localhost:8080", false, false},
		{"wildcard_empty_host", ":8080", false, true},
		{"wildcard_ipv4", "0.0.0.0:3868", false, true},
		{"wildcard_ipv6", "[::]:3868", false, true},
		{"external_ipv4", "10.0.0.5:8080", false, true},
		{"external_hostname", "udm-bridge.internal:8080", false, true},
		{"wildcard_allowed_with_override", ":8080", true, false},
		{"external_allowed_with_override", "0.0.0.0:3868", true, false},
		{"malformed_no_port", "127.0.0.1", false, true},
		{"malformed_override", "127.0.0.1", true, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateBindAddr(tc.addr, tc.allowNonLoopback)
			if (err != nil) != tc.wantErr {
				t.Errorf("validateBindAddr(%q, %v) err=%v, wantErr=%v", tc.addr, tc.allowNonLoopback, err, tc.wantErr)
			}
		})
	}
}

func TestGMLCMuxAuthAndBounds(t *testing.T) {
	store := hss.NewStore()
	store.Seed(sampleSubscribers()...)
	mux := newGMLCMux(udm.NewLocal(store), "sidecar-shared-secret")

	// Unauthenticated requests must return 401.
	for _, path := range []string{"/v1/subscriber/001010000000001", "/v1/vectors/001010000000001"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s: status = %d, want 401", path, rec.Code)
		}
	}

	// Authenticated request succeeds.
	req := httptest.NewRequest(http.MethodGet, "/v1/subscriber/001010000000001", nil)
	req.Header.Set("Authorization", "Bearer sidecar-shared-secret")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated subscriber: status = %d, want 200", rec.Code)
	}

	// Oversized n is rejected with 400.
	req = httptest.NewRequest(http.MethodGet, "/v1/vectors/001010000000001?n=999", nil)
	req.Header.Set("Authorization", "Bearer sidecar-shared-secret")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized n: status = %d, want 400 (max=%d)", rec.Code, api.MaxAuthVectors)
	}
}

func TestLoopbackDiameterEndToEnd(t *testing.T) {
	store := hss.NewStore()
	store.Seed(sampleSubscribers()...)
	local := udm.NewLocal(store)
	rb, err := ring.New(64)
	if err != nil {
		t.Fatalf("ring.New: %v", err)
	}
	handler := diamserver.NewHandler(local, rb, 1000, "arkhe-lcs.udm", "arkhe")
	// Loopback plaintext test: allow only the test DRA peer without TLS.
	handler.SetPeerAuth([]string{"arkhe-lcs.dra"}, false)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		handler.Serve(conn)
	}()

	client := udm.NewDiameter(ln.Addr().String(), "arkhe-lcs.dra", "arkhe")
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sd, err := client.GetSubscriberData(ctx, "001010000000001")
	if err != nil {
		t.Fatalf("GetSubscriberData over Diameter: %v", err)
	}
	if sd.MSISDN != "5511999990001" {
		t.Fatalf("MSISDN = %q, want 5511999990001", sd.MSISDN)
	}
}

func TestNewGMLCServerTimeouts(t *testing.T) {
	mux := http.NewServeMux()
	sharedCfg := api.DefaultGMLCServerConfig()

	t.Run("defaults_applied_for_zero_config", func(t *testing.T) {
		srv := newGMLCServer("127.0.0.1:0", mux, GMLCServerConfig{})
		if srv.Addr != "127.0.0.1:0" {
			t.Fatalf("Addr = %q, want 127.0.0.1:0", srv.Addr)
		}
		if srv.Handler != mux {
			t.Fatal("Handler mismatch")
		}
		if srv.ReadHeaderTimeout <= 0 || srv.ReadHeaderTimeout != sharedCfg.ReadHeaderTimeout {
			t.Fatalf("ReadHeaderTimeout = %v, want %v (> 0)", srv.ReadHeaderTimeout, sharedCfg.ReadHeaderTimeout)
		}
		if srv.ReadTimeout <= 0 || srv.ReadTimeout != sharedCfg.ReadTimeout {
			t.Fatalf("ReadTimeout = %v, want %v (> 0)", srv.ReadTimeout, sharedCfg.ReadTimeout)
		}
		if srv.WriteTimeout <= 0 || srv.WriteTimeout != sharedCfg.WriteTimeout {
			t.Fatalf("WriteTimeout = %v, want %v (> 0)", srv.WriteTimeout, sharedCfg.WriteTimeout)
		}
		if srv.IdleTimeout <= 0 || srv.IdleTimeout != sharedCfg.IdleTimeout {
			t.Fatalf("IdleTimeout = %v, want %v (> 0)", srv.IdleTimeout, sharedCfg.IdleTimeout)
		}
		if DefaultGMLCServerConfig().ShutdownTimeout != sharedCfg.ShutdownTimeout {
			t.Fatalf("ShutdownTimeout = %v, want %v", DefaultGMLCServerConfig().ShutdownTimeout, sharedCfg.ShutdownTimeout)
		}
	})

	t.Run("custom_overrides_preserve_other_defaults", func(t *testing.T) {
		custom := GMLCServerConfig{
			ReadTimeout:  2 * time.Second,
			WriteTimeout: 3 * time.Second,
		}
		srv := newGMLCServer("127.0.0.1:0", mux, custom)
		if srv.ReadHeaderTimeout != DefaultReadHeaderTimeout {
			t.Fatalf("ReadHeaderTimeout = %v, want %v", srv.ReadHeaderTimeout, DefaultReadHeaderTimeout)
		}
		if srv.ReadTimeout != 2*time.Second {
			t.Fatalf("ReadTimeout = %v, want 2s", srv.ReadTimeout)
		}
		if srv.WriteTimeout != 3*time.Second {
			t.Fatalf("WriteTimeout = %v, want 3s", srv.WriteTimeout)
		}
		if srv.IdleTimeout != DefaultIdleTimeout {
			t.Fatalf("IdleTimeout = %v, want %v", srv.IdleTimeout, DefaultIdleTimeout)
		}
	})
}

func TestRunStatsReporterStopsOnContextCancel(t *testing.T) {
	t.Run("stops_immediately_on_cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			runStatsReporter(ctx, 5*time.Second, func() {})
		}()

		cancel()
		select {
		case <-done:
		case <-time.After(200 * time.Millisecond):
			t.Fatal("runStatsReporter não encerrou imediatamente ao cancelar o contexto")
		}
	})

	t.Run("ticks_and_stops_cleanly", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var ticks atomic.Int64
		ticked := make(chan struct{}, 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			runStatsReporter(ctx, 10*time.Millisecond, func() {
				if ticks.Add(1) == 1 {
					select {
					case ticked <- struct{}{}:
					default:
					}
				}
			})
		}()

		select {
		case <-ticked:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("runStatsReporter não disparou tick dentro do prazo esperado")
		}

		cancel()
		select {
		case <-done:
		case <-time.After(200 * time.Millisecond):
			t.Fatal("runStatsReporter vazou goroutine após cancelamento do contexto")
		}
		if ticks.Load() < 1 {
			t.Fatalf("esperado ao menos 1 tick, obtido %d", ticks.Load())
		}
	})
}

type fakeShutdowner struct {
	gotDeadline bool
	deadline    time.Time
}

func (f *fakeShutdowner) Shutdown(ctx context.Context) error {
	f.deadline, f.gotDeadline = ctx.Deadline()
	return nil
}

func TestShutdownServerEnforcesDeadline(t *testing.T) {
	t.Run("context_has_bounded_deadline", func(t *testing.T) {
		fake := &fakeShutdowner{}
		timeout := 250 * time.Millisecond
		before := time.Now()
		if err := shutdownServer(fake, timeout); err != nil {
			t.Fatalf("shutdownServer retornou erro inesperado: %v", err)
		}
		if !fake.gotDeadline {
			t.Fatal("shutdownServer passou contexto sem deadline (ex.: context.Background())")
		}
		remaining := fake.deadline.Sub(before)
		if remaining <= 0 || remaining > timeout+50*time.Millisecond {
			t.Fatalf("deadline fora do limite esperado: %v (timeout=%v)", remaining, timeout)
		}
	})

	t.Run("zero_timeout_uses_default_deadline", func(t *testing.T) {
		fake := &fakeShutdowner{}
		before := time.Now()
		if err := shutdownServer(fake, 0); err != nil {
			t.Fatalf("shutdownServer retornou erro inesperado: %v", err)
		}
		if !fake.gotDeadline {
			t.Fatal("shutdownServer com timeout=0 passou contexto sem deadline")
		}
		remaining := fake.deadline.Sub(before)
		if remaining <= DefaultShutdownTimeout-time.Second || remaining > DefaultShutdownTimeout+100*time.Millisecond {
			t.Fatalf("deadline padrão fora do esperado: %v (default=%v)", remaining, DefaultShutdownTimeout)
		}
	})

	t.Run("real_http_server_enforces_deadline", func(t *testing.T) {
		inFlight := make(chan struct{})
		release := make(chan struct{})
		defer close(release)

		mux := http.NewServeMux()
		mux.HandleFunc("/block", func(w http.ResponseWriter, r *http.Request) {
			close(inFlight)
			<-release
			w.WriteHeader(http.StatusOK)
		})

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen loopback: %v", err)
		}
		srv := newGMLCServer(ln.Addr().String(), mux, DefaultGMLCServerConfig())
		defer srv.Close()

		serveDone := make(chan error, 1)
		go func() {
			serveDone <- srv.Serve(ln)
		}()

		clientDone := make(chan struct{})
		go func() {
			defer close(clientDone)
			resp, reqErr := http.Get("http://" + ln.Addr().String() + "/block")
			if reqErr == nil {
				_ = resp.Body.Close()
			}
		}()

		select {
		case <-inFlight:
		case <-time.After(time.Second):
			t.Fatal("requisição em voo não atingiu o handler")
		}

		start := time.Now()
		shutdownErrCh := make(chan error, 1)
		go func() {
			shutdownErrCh <- shutdownServer(srv, 50*time.Millisecond)
		}()

		var shutdownErr error
		select {
		case shutdownErr = <-shutdownErrCh:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("shutdownServer bloqueou indefinidamente sem aplicar deadline")
		}
		elapsed := time.Since(start)
		if !errors.Is(shutdownErr, context.DeadlineExceeded) {
			t.Fatalf("shutdownServer err = %v, esperado context.DeadlineExceeded", shutdownErr)
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("shutdownServer demorou %v para expirar prazo de 50ms", elapsed)
		}

		_ = srv.Close()
		<-serveDone
		<-clientDone
	})

	t.Run("shuts_down_cleanly_when_idle", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen loopback: %v", err)
		}
		srv := newGMLCServer(ln.Addr().String(), http.NewServeMux(), DefaultGMLCServerConfig())

		serveDone := make(chan error, 1)
		go func() {
			serveDone <- srv.Serve(ln)
		}()

		if err := shutdownServer(srv, time.Second); err != nil {
			t.Fatalf("esperado encerramento limpo, obtido err=%v", err)
		}
		if err := <-serveDone; err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Fatalf("Serve retornou erro inesperado: %v", err)
		}
	})
}
