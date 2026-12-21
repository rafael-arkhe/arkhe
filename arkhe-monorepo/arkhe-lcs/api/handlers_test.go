package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"arkhe-lcs/internal/hss"
	"arkhe-lcs/internal/sbi"
	"arkhe-lcs/internal/udm"
)

type validationSpyUDMClient struct {
	calls atomic.Int32
}

func (s *validationSpyUDMClient) GetSubscriberData(ctx context.Context, imsi string) (udm.SubscriberData, error) {
	s.calls.Add(1)
	return udm.SubscriberData{IMSI: imsi, Source: "spy"}, nil
}

func (s *validationSpyUDMClient) AuthenticationInformation(ctx context.Context, imsi, snName string, numVectors int) ([]udm.AuthVector, error) {
	s.calls.Add(1)
	return []udm.AuthVector{{Rand: "r1", Source: "spy"}}, nil
}

func (s *validationSpyUDMClient) Name() string { return "spy" }

func TestGMLCServerSubscriberAndVectorHandlerValidation(t *testing.T) {
	spy := &validationSpyUDMClient{}
	srv := NewGMLCServer(spy)

	// Valid numeric IMSI and imsi- prefixed IMSI succeed.
	for _, valid := range []string{"001010000000001", "imsi-001010000000001"} {
		req := httptest.NewRequest(http.MethodGet, "/v1/subscriber/"+valid, nil)
		req.SetPathValue("imsi", valid)
		rec := httptest.NewRecorder()
		srv.SubscriberHandler(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("SubscriberHandler(%q) status = %d, want 200", valid, rec.Code)
		}

		vreq := httptest.NewRequest(http.MethodGet, "/v1/vectors/"+valid, nil)
		vreq.SetPathValue("imsi", valid)
		vrec := httptest.NewRecorder()
		srv.VectorHandler(vrec, vreq)
		if vrec.Code != http.StatusOK {
			t.Errorf("VectorHandler(%q) status = %d, want 200", valid, vrec.Code)
		}
	}

	callsBefore := spy.calls.Load()
	adversarial := []string{
		"001010000000001/../../../internal/marker-am?probe=1#",
		"imsi-001010000000001/../../../internal/marker-am?probe=1#",
		"001010000000001?probe=1",
		"001010000000001#frag",
		"001010000000001..",
		"bad-imsi",
		"001010000000001 ",
	}
	for _, bad := range adversarial {
		req := httptest.NewRequest(http.MethodGet, "/v1/subscriber/bad", nil)
		req.SetPathValue("imsi", bad)
		rec := httptest.NewRecorder()
		srv.SubscriberHandler(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("SubscriberHandler(%q) status = %d, want 400", bad, rec.Code)
		}

		vreq := httptest.NewRequest(http.MethodGet, "/v1/vectors/bad", nil)
		vreq.SetPathValue("imsi", bad)
		vrec := httptest.NewRecorder()
		srv.VectorHandler(vrec, vreq)
		if vrec.Code != http.StatusBadRequest {
			t.Errorf("VectorHandler(%q) status = %d, want 400", bad, vrec.Code)
		}
	}
	if spy.calls.Load() != callsBefore {
		t.Errorf("expected 0 UDM client calls for invalid IMSIs, got %d", spy.calls.Load()-callsBefore)
	}
}

func TestGMLCGatewayServeHTTPValidation(t *testing.T) {
	var udmCalls atomic.Int32
	udmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		udmCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"gpsis": []string{"msisdn-5511999990001"},
		})
	}))
	defer udmSrv.Close()

	amfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"locationInfo": map[string]any{
				"cellId":            "460-00-1234",
				"tac":               "1a2b",
				"plmnId":            map[string]string{"mcc": "310", "mnc": "150"},
				"ageOfLocationInfo": 5,
			},
		})
	}))
	defer amfSrv.Close()

	nrfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
	}))
	defer nrfSrv.Close()

	nrfClient := sbi.NewNrfClient(nrfSrv.URL, "nf-1", "gmlc", "")
	gw := NewGMLCGateway(
		hss.NewHSSStateDaemon(1000, 0.8),
		nil,
		nil,
		nil,
		sbi.NewNudmSDMClient(udmSrv.URL, nrfClient),
		sbi.NewNamfLocationClient(amfSrv.URL, nrfClient),
	)

	bundle := generateMTLSBundle(t)
	verifiedTLS := &tls.ConnectionState{
		VerifiedChains: [][]*x509.Certificate{{bundle.validClientLeaf}},
	}

	// Valid SUPI succeeds.
	validBody, _ := json.Marshal(map[string]string{"supi": "imsi-001010000000001"})
	req := httptest.NewRequest(http.MethodPost, "/nlmf-lcs/v1/imsi-001010000000001/provide-location", bytes.NewReader(validBody))
	req.TLS = verifiedTLS
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid ServeHTTP status = %d, body = %s", rec.Code, rec.Body.String())
	}

	callsBefore := udmCalls.Load()
	adversarial := []string{
		"imsi-001010000000001/../../../internal/marker-am?probe=1#",
		"001010000000001/../../../internal/marker-am?probe=1#",
		"suci-0-310-150/../../../internal/marker?probe=1#",
		"nai-user/../../admin@3gppnetwork.org",
		"imsi-001010000000001?probe=1",
		"imsi-001010000000001#frag",
		"imsi-notdigits",
	}
	for _, bad := range adversarial {
		body, _ := json.Marshal(map[string]string{"supi": bad})
		req := httptest.NewRequest(http.MethodPost, "/nlmf-lcs/v1/x/provide-location", bytes.NewReader(body))
		req.TLS = verifiedTLS
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("ServeHTTP(%q) status = %d, want 400", bad, rec.Code)
		}
	}
	if udmCalls.Load() != callsBefore {
		t.Errorf("expected 0 outbound UDM calls for malformed SUPIs, got %d", udmCalls.Load()-callsBefore)
	}
}
