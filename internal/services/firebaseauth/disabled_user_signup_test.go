package firebaseauth_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDisabledUserSignupOnDefaultProject(t *testing.T) {
	mux := testFirebaseMux(t)
	project := "noctaxris-gcp-local"

	patch := httptest.NewRequest(http.MethodPatch, "/identitytoolkit.googleapis.com/v2/projects/"+project+"/config",
		bytes.NewReader([]byte(`{"client":{"permissions":{"disabledUserSignup":true}}}`)))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, patch)
	if rec.Code != http.StatusOK {
		t.Fatalf("patch config status=%d body=%s", rec.Code, rec.Body.String())
	}
	signUp := `{"email":"blocked@example.com","password":"hunter2-lab"}`
	req := httptest.NewRequest(http.MethodPost, "/identitytoolkit.googleapis.com/v1/accounts:signUp", bytes.NewReader([]byte(signUp)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatal("expected default-project sign-up to fail")
	}
	if !strings.Contains(rec.Body.String(), "OPERATION_NOT_ALLOWED") {
		t.Fatalf("body=%s", rec.Body.String())
	}
}

func TestDisabledUserSignupDoesNotBlockTenantSignUp(t *testing.T) {
	mux := testFirebaseMux(t)
	project := "noctaxris-gcp-local"

	patch := httptest.NewRequest(http.MethodPatch, "/identitytoolkit.googleapis.com/v2/projects/"+project+"/config",
		bytes.NewReader([]byte(`{"client":{"permissions":{"disabledUserSignup":true}}}`)))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, patch)
	if rec.Code != http.StatusOK {
		t.Fatal(rec.Body.String())
	}
	openBody := `{"displayName":"open","allowPasswordSignup":true}`
	req := httptest.NewRequest(http.MethodPost, "/identitytoolkit.googleapis.com/v2/projects/"+project+"/tenants?tenantId=open-t", bytes.NewReader([]byte(openBody)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatal(rec.Body.String())
	}
	signOpen := `{"email":"tenant-open@example.com","password":"hunter2-lab","tenantId":"open-t"}`
	req = httptest.NewRequest(http.MethodPost, "/identitytoolkit.googleapis.com/v1/accounts:signUp", bytes.NewReader([]byte(signOpen)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("tenant sign-up status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestTenantDisabledUserSignupReturnsAdminOnlyOperation(t *testing.T) {
	mux := testFirebaseMux(t)
	project := "noctaxris-gcp-local"
	base := "/identitytoolkit.googleapis.com/v2/projects/" + project + "/tenants"
	create := `{"displayName":"staff","allowPasswordSignup":true,"client":{"permissions":{"disabled_user_signup":true}}}`
	req := httptest.NewRequest(http.MethodPost, base+"?tenantId=staff-t", bytes.NewReader([]byte(create)))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create staff tenant status=%d body=%s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, base+"/staff-t", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"disabled_user_signup":true`) {
		t.Fatalf("get staff tenant status=%d body=%s", rec.Code, rec.Body.String())
	}
	sign := `{"email":"staff@example.com","password":"hunter2-lab","tenantId":"staff-t"}`
	req = httptest.NewRequest(http.MethodPost, "/identitytoolkit.googleapis.com/v1/accounts:signUp", bytes.NewReader([]byte(sign)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "ADMIN_ONLY_OPERATION") {
		t.Fatalf("disabled_user_signup sign-up status=%d body=%s", rec.Code, rec.Body.String())
	}
	patch := `{"client":{"permissions":{"disabled_user_signup":false}}}`
	req = httptest.NewRequest(http.MethodPatch, base+"/staff-t", bytes.NewReader([]byte(patch)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"disabled_user_signup":false`) {
		t.Fatalf("patch staff tenant status=%d body=%s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodPost, "/identitytoolkit.googleapis.com/v1/accounts:signUp", bytes.NewReader([]byte(sign)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sign-up after clearing disabled_user_signup status=%d body=%s", rec.Code, rec.Body.String())
	}
}
