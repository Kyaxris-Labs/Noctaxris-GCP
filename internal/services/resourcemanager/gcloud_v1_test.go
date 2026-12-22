package resourcemanager_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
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
