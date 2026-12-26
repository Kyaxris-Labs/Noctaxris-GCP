package iam_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestServiceAccountEtagIsPaddedBase64URL(t *testing.T) {
	h := openIAM(t)
	const project = "noctaxris-gcp-local"
	email := seedServiceAccount(t, h.store, project, "etag-sa")
	h.setWho("root@"+project+".iam.gserviceaccount.com", true)
	req := httptest.NewRequest(http.MethodGet, "/v1/projects/"+project+"/serviceAccounts/"+email, nil)
	rec := httptest.NewRecorder()
	h.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("get service account status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	etag, _ := body["etag"].(string)
	if etag == "" {
		t.Fatalf("service account response has no etag: %#v", body)
	}
	if _, err := base64.URLEncoding.DecodeString(etag); err != nil {
		t.Fatalf("etag %q is not padded base64url: %v", etag, err)
	}
}
