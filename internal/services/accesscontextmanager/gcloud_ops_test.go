package accesscontextmanager_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGcloudOperationPollRoute(t *testing.T) {
	mux, _ := acmMux(t)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/operations/acat.p2-test-operation", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("operation poll: %d %s", rec.Code, rec.Body.String())
	}
	var op map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &op); err != nil {
		t.Fatal(err)
	}
	if op["done"] != true || op["name"] != "operations/acat.p2-test-operation" {
		t.Fatalf("operation response = %#v", op)
	}
}

func TestGcloudPerimeterUpdateStatusMerge(t *testing.T) {
	mux, _ := acmMux(t)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/accessPolicies?policyId=p1",
		bytes.NewReader([]byte(`{"parent":"organizations/noctaxris-gcp-org","title":"Policy"}`))))
	if rec.Code != http.StatusOK {
		t.Fatalf("create policy: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/accessPolicies/p1/servicePerimeters?servicePerimeterId=sp1",
		bytes.NewReader([]byte(`{"title":"Perimeter","status":{"resources":["projects/p1"],"restrictedServices":["cloudkms.googleapis.com"]}}`))))
	if rec.Code != http.StatusOK {
		t.Fatalf("create perimeter: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPatch, "/v1/accessPolicies/p1/servicePerimeters/sp1?updateMask=status.resources",
		bytes.NewReader([]byte(`{"status":{"resources":["projects/p1","projects/p2"]}}`))))
	if rec.Code != http.StatusOK {
		t.Fatalf("patch resources: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/accessPolicies/p1/servicePerimeters/sp1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("get perimeter: %d %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Status struct {
			Resources          []string `json:"resources"`
			RestrictedServices []string `json:"restrictedServices"`
		} `json:"status"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Status.Resources) != 2 || len(got.Status.RestrictedServices) != 1 {
		t.Fatalf("status after dotted patch = %s", rec.Body.String())
	}
}
