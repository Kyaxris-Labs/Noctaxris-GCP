package firebaseauth_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIdentityToolkitTenantsSignupGate(t *testing.T) {
	mux := testFirebaseMux(t)
	project := "noctaxris-gcp-local"

	openBody := `{"displayName":"open","allowPasswordSignup":true}`
	req := httptest.NewRequest(http.MethodPost, "/identitytoolkit.googleapis.com/v2/projects/"+project+"/tenants?tenantId=open-t", bytes.NewReader([]byte(openBody)))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create open tenant status=%d body=%s", rec.Code, rec.Body.String())
	}

	lockedBody := `{"displayName":"locked","allowPasswordSignup":false}`
	req = httptest.NewRequest(http.MethodPost, "/identitytoolkit.googleapis.com/v2/projects/"+project+"/tenants?tenantId=locked-t", bytes.NewReader([]byte(lockedBody)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create locked tenant status=%d body=%s", rec.Code, rec.Body.String())
	}

	signOpen := `{"email":"a@example.com","password":"hunter2-lab","tenantId":"open-t"}`
	req = httptest.NewRequest(http.MethodPost, "/identitytoolkit.googleapis.com/v1/accounts:signUp", bytes.NewReader([]byte(signOpen)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("open signup status=%d body=%s", rec.Code, rec.Body.String())
	}

	signLocked := `{"email":"b@example.com","password":"hunter2-lab","tenantId":"locked-t"}`
	req = httptest.NewRequest(http.MethodPost, "/identitytoolkit.googleapis.com/v1/accounts:signUp", bytes.NewReader([]byte(signLocked)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("locked signup status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte("admin-restricted-operation")) {
		t.Fatalf("locked body=%s", rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/identitytoolkit.googleapis.com/v2/projects/"+project+"/tenants", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("list tenants status=%d body=%s", rec.Code, rec.Body.String())
	}
	var listed map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	tenants, _ := listed["tenants"].([]any)
	if len(tenants) < 2 {
		t.Fatalf("tenants=%#v", listed)
	}

	pathOpen := `{"email":"path@example.com","password":"hunter2-lab","returnSecureToken":true}`
	req = httptest.NewRequest(http.MethodPost, "/identitytoolkit.googleapis.com/v1/projects/"+project+"/tenants/open-t/accounts:signUp", bytes.NewReader([]byte(pathOpen)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("path signup status=%d body=%s", rec.Code, rec.Body.String())
	}
	var signed map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &signed); err != nil {
		t.Fatal(err)
	}
	idToken, _ := signed["idToken"].(string)
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		t.Fatalf("idToken=%q", idToken)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(payload, []byte(`"tenant":"open-t"`)) {
		t.Fatalf("id token payload=%s", payload)
	}

	req = httptest.NewRequest(http.MethodPost, "/identitytoolkit.googleapis.com/v1/projects/"+project+"/tenants/locked-t/accounts:signUp", bytes.NewReader([]byte(`{"email":"locked-path@example.com","password":"hunter2-lab"}`)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !bytes.Contains(rec.Body.Bytes(), []byte("admin-restricted-operation")) {
		t.Fatalf("locked path status=%d body=%s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodPost, "/identitytoolkit.googleapis.com/v1/projects/"+project+"/tenants/missing-t/accounts:signUp", bytes.NewReader([]byte(`{"email":"missing@example.com","password":"hunter2-lab"}`)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound || !bytes.Contains(rec.Body.Bytes(), []byte("tenant not found")) {
		t.Fatalf("unknown tenant status=%d body=%s", rec.Code, rec.Body.String())
	}
}
