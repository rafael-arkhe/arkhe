package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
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
