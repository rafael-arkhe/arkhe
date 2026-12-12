package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"arkhe-lcs/internal/hss"
	"arkhe-lcs/internal/udm"
)

type spyUDMClient struct {
	delegate udm.Client
	calls    int
	lastN    int
}

func (s *spyUDMClient) GetSubscriberData(ctx context.Context, imsi string) (udm.SubscriberData, error) {
	return s.delegate.GetSubscriberData(ctx, imsi)
}

func (s *spyUDMClient) AuthenticationInformation(ctx context.Context, imsi, snName string, numVectors int) ([]udm.AuthVector, error) {
	s.calls++
	s.lastN = numVectors
	return s.delegate.AuthenticationInformation(ctx, imsi, snName, numVectors)
}

func (s *spyUDMClient) Name() string { return s.delegate.Name() }

func TestVectorHandlerCountBounds(t *testing.T) {
	const imsi = "001010000000001"
	store := hss.NewStore()
	store.Seed(hss.Subscriber{IMSI: imsi})

	tests := []struct {
		name       string
		query      string
		wantStatus int
		wantCalls  int
		wantCount  int
		wantErrMsg string
	}{
		{
			name:       "default n omitted",
			query:      "",
			wantStatus: http.StatusOK,
			wantCalls:  1,
			wantCount:  1,
		},
		{
			name:       "n=1 accepted",
			query:      "?n=1",
			wantStatus: http.StatusOK,
			wantCalls:  1,
			wantCount:  1,
		},
		{
			name:       "n=MaxAuthVectors accepted",
			query:      fmt.Sprintf("?n=%d", udm.MaxAuthVectors),
			wantStatus: http.StatusOK,
			wantCalls:  1,
			wantCount:  udm.MaxAuthVectors,
		},
		{
			name:       "n=0 rejected",
			query:      "?n=0",
			wantStatus: http.StatusBadRequest,
			wantCalls:  0,
			wantErrMsg: fmt.Sprintf("n must be between 1 and %d", udm.MaxAuthVectors),
		},
		{
			name:       "n=-1 rejected",
			query:      "?n=-1",
			wantStatus: http.StatusBadRequest,
			wantCalls:  0,
			wantErrMsg: fmt.Sprintf("n must be between 1 and %d", udm.MaxAuthVectors),
		},
		{
			name:       "n=-5 rejected",
			query:      "?n=-5",
			wantStatus: http.StatusBadRequest,
			wantCalls:  0,
			wantErrMsg: fmt.Sprintf("n must be between 1 and %d", udm.MaxAuthVectors),
		},
		{
			name:       "n=MaxAuthVectors+1 rejected",
			query:      fmt.Sprintf("?n=%d", udm.MaxAuthVectors+1),
			wantStatus: http.StatusBadRequest,
			wantCalls:  0,
			wantErrMsg: fmt.Sprintf("n must be between 1 and %d", udm.MaxAuthVectors),
		},
		{
			name:       "n=10000 rejected",
			query:      "?n=10000",
			wantStatus: http.StatusBadRequest,
			wantCalls:  0,
			wantErrMsg: fmt.Sprintf("n must be between 1 and %d", udm.MaxAuthVectors),
		},
		{
			name:       "n non-integer rejected",
			query:      "?n=abc",
			wantStatus: http.StatusBadRequest,
			wantCalls:  0,
			wantErrMsg: "invalid n",
		},
		{
			name:       "n integer overflow rejected",
			query:      "?n=99999999999999999999999999",
			wantStatus: http.StatusBadRequest,
			wantCalls:  0,
			wantErrMsg: "invalid n",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spy := &spyUDMClient{delegate: udm.NewLocal(store)}
			srv := NewGMLCServer(spy)

			mux := http.NewServeMux()
			mux.HandleFunc("GET /v1/vectors/{imsi}", srv.VectorHandler)

			req := httptest.NewRequest(http.MethodGet, "/v1/vectors/"+imsi+tc.query, nil)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status: got %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if spy.calls != tc.wantCalls {
				t.Fatalf("udm client calls: got %d, want %d", spy.calls, tc.wantCalls)
			}

			if tc.wantStatus == http.StatusOK {
				var vecs []udm.AuthVector
				if err := json.Unmarshal(rec.Body.Bytes(), &vecs); err != nil {
					t.Fatalf("decode response: %v", err)
				}
				if len(vecs) != tc.wantCount {
					t.Fatalf("vectors: got %d, want %d", len(vecs), tc.wantCount)
				}
				if spy.lastN != tc.wantCount {
					t.Fatalf("forwarded n: got %d, want %d", spy.lastN, tc.wantCount)
				}
				return
			}

			var errBody map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &errBody); err != nil {
				t.Fatalf("decode error response: %v", err)
			}
			if errBody["error"] != tc.wantErrMsg {
				t.Fatalf("error message: got %q, want %q", errBody["error"], tc.wantErrMsg)
			}
		})
	}
}
