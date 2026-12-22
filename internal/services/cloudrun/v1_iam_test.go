package cloudrun_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/services/cloudrun"
)

func TestGcloudV1ServiceIAM(t *testing.T) {
	mux := mountCloudRun(t, nil)
	project := "noctaxris-gcp-local"
	loc := cloudrun.DefaultLocation
	v2Base := "/v2/projects/" + project + "/locations/" + loc + "/services"
	body := `{"template":{"containers":[{"image":"demo"}]}}`
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, v2Base+"?serviceId=v1iam", bytes.NewReader([]byte(body))))
	if rec.Code != http.StatusOK {
		t.Fatalf("create service: %d %s", rec.Code, rec.Body.String())
	}

	v1URL := "/v1/projects/" + project + "/locations/" + loc + "/services/v1iam:getIamPolicy"
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, v1URL, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("v1 getIamPolicy: %d %s", rec.Code, rec.Body.String())
	}
}
