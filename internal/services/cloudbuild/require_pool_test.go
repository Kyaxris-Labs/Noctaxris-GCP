package cloudbuild_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCloudBuildRequireWorkerPoolRejectsUnpooled(t *testing.T) {
	t.Setenv("NOCTAXRIS_GCP_CLOUDBUILD_REQUIRE_POOL", "1")
	_, mux, _ := setupStepExec(t)
	const project = "noctaxris-gcp-local"

	req := httptest.NewRequest(http.MethodPost, "/v1/projects/"+project+"/builds",
		bytes.NewReader([]byte(`{"steps":[{"name":"alpine:3.23","args":["true"]}]}`)))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "FAILED_PRECONDITION") {
		t.Fatalf("unpooled build status=%d body=%s", rec.Code, rec.Body.String())
	}

	poolReq := httptest.NewRequest(http.MethodPost,
		"/v1/projects/"+project+"/locations/us-central1/workerPools?workerPoolId=required-pool",
		bytes.NewReader([]byte(`{"displayName":"required"}`)))
	poolRec := httptest.NewRecorder()
	mux.ServeHTTP(poolRec, poolReq)
	if poolRec.Code != http.StatusOK {
		t.Fatalf("create pool status=%d body=%s", poolRec.Code, poolRec.Body.String())
	}
	poolName := "projects/" + project + "/locations/us-central1/workerPools/required-pool"
	body := `{"steps":[{"name":"alpine:3.23","args":["true"]}],"options":{"pool":{"name":"` + poolName + `"}}}`
	req = httptest.NewRequest(http.MethodPost, "/v1/projects/"+project+"/builds", bytes.NewReader([]byte(body)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("pooled build status=%d body=%s", rec.Code, rec.Body.String())
	}
}
