package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
	mux.Handle("GET /v1/subscriber/{imsi}", BearerAuthFunc(token, gm.SubscriberHandler))
	mux.Handle("GET /v1/vectors/{imsi}", BearerAuthFunc(token, gm.VectorHandler))
	return mux
}

func TestGMLCServerBearerAuth(t *testing.T) {
	const validToken = "s3cr3t-gmlc-token"
	handler := newTestGMLCMux(validToken)

	cases := []struct {
		name       string
		path       string
		authHeader string
		wantStatus int
	}{
		{
			name:       "subscriber missing auth",
			path:       "/v1/subscriber/001010000000001",
			authHeader: "",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "subscriber wrong scheme",
			path:       "/v1/subscriber/001010000000001",
			authHeader: "Basic " + validToken,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "subscriber wrong token",
			path:       "/v1/subscriber/001010000000001",
			authHeader: "Bearer wrong-token",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "subscriber valid token",
			path:       "/v1/subscriber/001010000000001",
			authHeader: "Bearer " + validToken,
			wantStatus: http.StatusOK,
		},
		{
			name:       "vectors missing auth",
			path:       "/v1/vectors/001010000000001",
			authHeader: "",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "vectors invalid token",
			path:       "/v1/vectors/001010000000001",
			authHeader: "Bearer invalid",
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "vectors valid token",
			path:       "/v1/vectors/001010000000001",
			authHeader: "Bearer " + validToken,
			wantStatus: http.StatusOK,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			if tc.authHeader != "" {
				req.Header.Set("Authorization", tc.authHeader)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status: got %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantStatus == http.StatusUnauthorized && rec.Header().Get("WWW-Authenticate") != "Bearer" {
				t.Errorf("expected WWW-Authenticate: Bearer header")
			}
		})
	}
}

func TestBearerAuthMiddlewareFailsClosedOnEmptyExpectedToken(t *testing.T) {
	handler := newTestGMLCMux("")
	req := httptest.NewRequest(http.MethodGet, "/v1/subscriber/001010000000001", nil)
	req.Header.Set("Authorization", "Bearer anything")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when expectedToken is empty, got %d", rec.Code)
	}
}

func TestVectorHandlerBoundsN(t *testing.T) {
	const validToken = "s3cr3t-gmlc-token"
	handler := newTestGMLCMux(validToken)

	badQueries := []string{"n=0", "n=-1", "n=6", "n=1000", "n=abc"}
	for _, q := range badQueries {
		req := httptest.NewRequest(http.MethodGet, "/v1/vectors/001010000000001?"+q, nil)
		req.Header.Set("Authorization", "Bearer "+validToken)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("query %q: got status %d, want 400", q, rec.Code)
		}
	}

	goodQueries := []struct {
		query   string
		wantLen int
	}{
		{"", 1},
		{"n=1", 1},
		{"n=3", 3},
		{"n=5", 5},
	}
	for _, tc := range goodQueries {
		path := "/v1/vectors/001010000000001"
		if tc.query != "" {
			path += "?" + tc.query
		}
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+validToken)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("query %q: got status %d, want 200", tc.query, rec.Code)
		}
		var vecs []udm.AuthVector
		if err := json.Unmarshal(rec.Body.Bytes(), &vecs); err != nil {
			t.Fatalf("decode vectors: %v", err)
		}
		if len(vecs) != tc.wantLen {
			t.Errorf("query %q: got %d vectors, want %d", tc.query, len(vecs), tc.wantLen)
		}
	}
}
