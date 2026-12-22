package kms_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGcloudKMSBase64URLAndCRC(t *testing.T) {
	mux, project := setupKMS(t)
	loc := "global"
	ringURL := "/v1/projects/" + project + "/locations/" + loc + "/keyRings?keyRingId=gcloud-ring"
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, ringURL, bytes.NewReader([]byte("{}"))))
	if rec.Code != http.StatusOK {
		t.Fatalf("create ring: %d %s", rec.Code, rec.Body.String())
	}

	keyURL := "/v1/projects/" + project + "/locations/" + loc + "/keyRings/gcloud-ring/cryptoKeys?cryptoKeyId=gcloud-key"
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, keyURL, bytes.NewReader([]byte(`{"purpose":"ENCRYPT_DECRYPT"}`))))
	if rec.Code != http.StatusOK {
		t.Fatalf("create key: %d %s", rec.Code, rec.Body.String())
	}

	plain := []byte("gcloud-encrypt-plaintext")
	plainURL := base64.RawURLEncoding.EncodeToString(plain)
	encURL := "/v1/projects/" + project + "/locations/" + loc + "/keyRings/gcloud-ring/cryptoKeys/gcloud-key:encrypt"
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, encURL, bytes.NewReader([]byte(`{"plaintext":"`+plainURL+`"}`))))
	if rec.Code != http.StatusOK {
		t.Fatalf("encrypt: %d %s", rec.Code, rec.Body.String())
	}
	var encResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &encResp); err != nil {
		t.Fatal(err)
	}
	if encResp["ciphertextCrc32c"] == "" || encResp["ciphertextCrc32c"] == nil {
		t.Fatalf("encrypt missing ciphertextCrc32c: %#v", encResp)
	}
	ct, _ := encResp["ciphertext"].(string)
	rawCt, err := base64.StdEncoding.DecodeString(ct)
	if err != nil {
		t.Fatal(err)
	}
	ctURL := base64.RawURLEncoding.EncodeToString(rawCt)

	decURL := "/v1/projects/" + project + "/locations/" + loc + "/keyRings/gcloud-ring/cryptoKeys/gcloud-key:decrypt"
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, decURL, bytes.NewReader([]byte(`{"ciphertext":"`+ctURL+`"}`))))
	if rec.Code != http.StatusOK {
		t.Fatalf("decrypt url-safe: %d %s", rec.Code, rec.Body.String())
	}
	var decResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &decResp); err != nil {
		t.Fatal(err)
	}
	if decResp["plaintextCrc32c"] == "" || decResp["plaintextCrc32c"] == nil {
		t.Fatalf("decrypt missing plaintextCrc32c: %#v", decResp)
	}
	gotRaw, _ := decResp["plaintext"].(string)
	got, err := base64.StdEncoding.DecodeString(gotRaw)
	if err != nil || string(got) != string(plain) {
		t.Fatalf("plaintext = %q err=%v", got, err)
	}

	iamURL := "/v1/projects/" + project + "/locations/" + loc + "/keyRings/gcloud-ring/cryptoKeys/gcloud-key:getIamPolicy"
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, iamURL, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET getIamPolicy: %d %s", rec.Code, rec.Body.String())
	}
	var pol map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &pol); err != nil {
		t.Fatalf("policy JSON: %v body=%s", err, rec.Body.String())
	}
	if _, ok := pol["bindings"]; !ok {
		t.Fatalf("policy response missing bindings: %s", rec.Body.String())
	}
}
