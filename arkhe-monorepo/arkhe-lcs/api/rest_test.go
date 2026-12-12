package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"arkhe-lcs/internal/hss"
	"arkhe-lcs/internal/udm"
)

func newTestGMLCMux(token string) http.Handler {
	store := hss.NewStore()
	store.Seed(hss.Subscriber{
		IMSI:   "001010000000001",
		MSISDN: "5511999990001",
		Slice:  hss.SliceInfo{SST: "1", SD: "010203"},
	})
	gm := NewGMLCServer(udm.NewLocal(store))
	mux := http.NewServeMux()
	mux.Handle("GET /v1/subscriber/{imsi}", RequireBearerToken(token, http.HandlerFunc(gm.SubscriberHandler)))
	mux.Handle("GET /v1/vectors/{imsi}", RequireBearerToken(token, http.HandlerFunc(gm.VectorHandler)))
	return mux
}

func TestRequireBearerToken(t *testing.T) {
	const validToken = "super-secret-mesh-token"
	mux := newTestGMLCMux(validToken)

	endpoints := []string{
		"/v1/subscriber/001010000000001",
		"/v1/vectors/001010000000001",
	}

	for _, ep := range endpoints {
		t.Run("missing_auth_"+ep, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, ep, nil)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
			if rec.Header().Get("WWW-Authenticate") == "" {
				t.Error("expected WWW-Authenticate header on 401")
			}
		})

		t.Run("wrong_scheme_"+ep, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, ep, nil)
			req.Header.Set("Authorization", "Basic "+validToken)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
		})

		t.Run("wrong_token_"+ep, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, ep, nil)
			req.Header.Set("Authorization", "Bearer wrong-token")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
		})

		t.Run("valid_token_"+ep, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, ep, nil)
			req.Header.Set("Authorization", "Bearer "+validToken)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestRequireBearerTokenFailClosedWhenEmpty(t *testing.T) {
	mux := newTestGMLCMux("")
	for _, hdr := range []string{"", "Bearer ", "Bearer anything"} {
		req := httptest.NewRequest(http.MethodGet, "/v1/subscriber/001010000000001", nil)
		if hdr != "" {
			req.Header.Set("Authorization", hdr)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("header %q: status = %d, want 401", hdr, rec.Code)
		}
	}
}

func TestVectorHandlerBounds(t *testing.T) {
	const token = "mesh-token"
	mux := newTestGMLCMux(token)

	badValues := []string{"0", "-1", "-100", strconv.Itoa(MaxAuthVectors + 1), "999999", "abc"}
	for _, n := range badValues {
		t.Run("reject_n="+n, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/v1/vectors/001010000000001?n="+n, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("n=%s: status = %d, want 400 (body=%s)", n, rec.Code, rec.Body.String())
			}
		})
	}

	goodValues := []int{1, 5, MaxAuthVectors}
	for _, n := range goodValues {
		t.Run("accept_n="+strconv.Itoa(n), func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/v1/vectors/001010000000001?n="+strconv.Itoa(n), nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("n=%d: status = %d, want 200 (body=%s)", n, rec.Code, rec.Body.String())
			}
			var vecs []udm.AuthVector
			if err := json.Unmarshal(rec.Body.Bytes(), &vecs); err != nil {
				t.Fatalf("unmarshal vectors: %v", err)
			}
			if len(vecs) != n {
				t.Fatalf("got %d vectors, want %d", len(vecs), n)
			}
		})
	}
}
