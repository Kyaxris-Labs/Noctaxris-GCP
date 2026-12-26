package resourcemanager_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

func TestGcloudV1ProjectGetIamPolicy(t *testing.T) {
	mux, _ := openCRM(t)
	project := "noctaxris-gcp-local"
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/projects/"+project+":getIamPolicy", bytes.NewReader([]byte(`{}`))))
	if rec.Code != http.StatusOK {
		t.Fatalf("v1 project getIamPolicy: %d %s", rec.Code, rec.Body.String())
	}
}

func TestGcloudV1ProjectDescribe(t *testing.T) {
	mux, _ := openCRM(t)
	project := "noctaxris-gcp-local"
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/projects/"+project, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("v1 project get: %d %s", rec.Code, rec.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["projectId"] != project || got["lifecycleState"] != "ACTIVE" {
		t.Fatalf("v1 project=%#v", got)
	}
	if _, ok := got["projectNumber"].(string); !ok || got["projectNumber"] == "" {
		t.Fatalf("v1 projectNumber=%#v", got["projectNumber"])
	}
	if name, _ := got["name"].(string); name == "" {
		t.Fatalf("v1 project name=%#v", got["name"])
	}
	parent, _ := got["parent"].(map[string]any)
	if parent["type"] != "organization" || parent["id"] != store.DefaultOrganizationID {
		t.Fatalf("v1 project parent=%#v", parent)
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/projects/missing-project", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing v1 project status=%d body=%s", rec.Code, rec.Body.String())
	}
}
