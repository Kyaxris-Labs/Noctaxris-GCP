package secretmanager_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestGcloudSecretSlashNamespaceAndGETIamPolicy(t *testing.T) {
	mux, project := setupSecretManager(t)
	secretID := "railmount/release"
	createURL := "/v1/projects/" + project + "/secrets?secretId=" + url.QueryEscape(secretID)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, createURL, bytes.NewReader([]byte(`{"replication":{"automatic":{}}}`))))
	if rec.Code != http.StatusOK {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}

	payload := base64.StdEncoding.EncodeToString([]byte(`{"release_ref":"flag"}`))
	addURL := "/v1/projects/" + project + "/secrets/" + secretID + ":addVersion"
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, addURL, bytes.NewReader([]byte(`{"payload":{"data":"`+payload+`"}}`))))
	if rec.Code != http.StatusOK {
		t.Fatalf("addVersion: %d %s", rec.Code, rec.Body.String())
	}

	// gcloud builds the URL with the literal slash, without percent-encoding it.
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/projects/"+project+"/secrets/"+secretID+":getIamPolicy", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET getIamPolicy: %d %s", rec.Code, rec.Body.String())
	}
	var pol map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &pol); err != nil {
		t.Fatalf("policy JSON: %v body=%s", err, rec.Body.String())
	}
	if _, ok := pol["bindings"]; !ok {
		t.Fatalf("GET getIamPolicy returned secret metadata instead of policy: %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/projects/"+project+"/secrets/"+secretID, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET secret: %d %s", rec.Code, rec.Body.String())
	}
	var sec map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &sec); err != nil || sec["name"] == nil {
		t.Fatalf("secret JSON: %v body=%s", err, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/projects/"+project+"/secrets/"+secretID+"/versions", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("list versions: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/projects/"+project+"/secrets/"+secretID+"/versions/1:access", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("access version: %d %s", rec.Code, rec.Body.String())
	}
}
