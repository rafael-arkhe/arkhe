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

func TestNewGMLCHTTPServerAppliesSharedTimeouts(t *testing.T) {
	store := hss.NewStore()
	store.Seed(sampleSubscribers()...)
	mux := newGMLCMux(udm.NewLocal(store), "sidecar-shared-secret")

	cfg := api.DefaultGMLCServerConfig()
	srv := newGMLCHTTPServer("127.0.0.1:8080", mux)

	if srv.Addr != "127.0.0.1:8080" {
		t.Fatalf("Addr = %q, want 127.0.0.1:8080", srv.Addr)
	}
	if srv.ReadHeaderTimeout != cfg.ReadHeaderTimeout || srv.ReadHeaderTimeout <= 0 {
		t.Fatalf("ReadHeaderTimeout = %v, want %v", srv.ReadHeaderTimeout, cfg.ReadHeaderTimeout)
	}
	if srv.ReadTimeout != cfg.ReadTimeout || srv.ReadTimeout <= 0 {
		t.Fatalf("ReadTimeout = %v, want %v", srv.ReadTimeout, cfg.ReadTimeout)
	}
	if srv.WriteTimeout != cfg.WriteTimeout || srv.WriteTimeout <= 0 {
		t.Fatalf("WriteTimeout = %v, want %v", srv.WriteTimeout, cfg.WriteTimeout)
	}
	if srv.IdleTimeout != cfg.IdleTimeout || srv.IdleTimeout <= 0 {
		t.Fatalf("IdleTimeout = %v, want %v", srv.IdleTimeout, cfg.IdleTimeout)
	}
}

func TestRunMetricsReporterCancelsOnContextDone(t *testing.T) {
	t.Run("ticks periodically and stops on cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var ticks atomic.Int64
		ticked := make(chan struct{}, 2)
		done := make(chan struct{})

		go func() {
			defer close(done)
			runMetricsReporter(ctx, 10*time.Millisecond, func() {
				if ticks.Add(1) <= 2 {
					ticked <- struct{}{}
				}
			})
		}()

		for i := 0; i < 2; i++ {
			select {
			case <-ticked:
			case <-time.After(500 * time.Millisecond):
				cancel()
				t.Fatalf("timed out waiting for tick %d", i+1)
			}
		}

		cancel()
		select {
		case <-done:
		case <-time.After(200 * time.Millisecond):
			t.Fatal("metrics reporter did not exit after context cancellation")
		}
	})

	t.Run("exits promptly on long interval without blocking on sleep", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})

		go func() {
			defer close(done)
			runMetricsReporter(ctx, 5*time.Second, func() {})
		}()

		start := time.Now()
		cancel()
		select {
		case <-done:
			if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
				t.Fatalf("metrics reporter took too long to cancel: %v", elapsed)
			}
		case <-time.After(200 * time.Millisecond):
			t.Fatal("metrics reporter blocked instead of cancelling on ctx.Done()")
		}
	})
}

func TestShutdownHTTPServerEnforcesTimeoutDeadline(t *testing.T) {
	t.Run("returns DeadlineExceeded when in-flight request exceeds shutdown timeout", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		mux := http.NewServeMux()
		mux.HandleFunc("/block", func(w http.ResponseWriter, r *http.Request) {
			close(entered)
			<-release
			w.WriteHeader(http.StatusOK)
		})

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		srv := newGMLCHTTPServer(ln.Addr().String(), mux)

		serveDone := make(chan error, 1)
		go func() {
			serveDone <- srv.Serve(ln)
		}()

		clientDone := make(chan struct{})
		go func() {
			defer close(clientDone)
			resp, err := http.Get("http://" + ln.Addr().String() + "/block")
			if err == nil {
				_ = resp.Body.Close()
			}
		}()

		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			close(release)
			_ = srv.Close()
			t.Fatal("timed out waiting for in-flight request to enter handler")
		}

		start := time.Now()
		shutdownErr := shutdownHTTPServer(srv, 60*time.Millisecond)
		elapsed := time.Since(start)

		close(release)
		_ = srv.Close()
		<-clientDone
		<-serveDone

		if !errors.Is(shutdownErr, context.DeadlineExceeded) {
			t.Fatalf("shutdownHTTPServer err = %v, want context.DeadlineExceeded", shutdownErr)
		}
		if elapsed >= 500*time.Millisecond {
			t.Fatalf("shutdownHTTPServer took %v, expected abort near 60ms deadline", elapsed)
		}
	})

	t.Run("shuts down cleanly when idle", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		srv := newGMLCHTTPServer(ln.Addr().String(), http.NewServeMux())

		serveDone := make(chan error, 1)
		go func() {
			serveDone <- srv.Serve(ln)
		}()

		if err := shutdownHTTPServer(srv, time.Second); err != nil {
			t.Fatalf("expected clean shutdown, got err=%v", err)
		}
		if err := <-serveDone; err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Fatalf("Serve returned unexpected error: %v", err)
		}
	})
}
