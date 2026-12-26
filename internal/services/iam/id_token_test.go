package iam_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/jwtutil"
)

func TestGenerateIdTokenAuthzClaimsAndAlias(t *testing.T) {
	h := openIAM(t)
	const project = "noctaxris-gcp-local"
	caller := seedServiceAccount(t, h.store, project, "oidc-caller")
	target := seedServiceAccount(t, h.store, project, "oidc-target")
	saRes := "projects/" + project + "/serviceAccounts/" + target
	h.setWho(caller, false)

	post := func(path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader([]byte(body)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.mux.ServeHTTP(rec, req)
		return rec
	}

	path := "/v1/projects/" + project + "/serviceAccounts/" + target + ":generateIdToken"
	rec := post(path, `{"audience":"https://service.example","includeEmail":true}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("ungranted generateIdToken status=%d body=%s", rec.Code, rec.Body.String())
	}

	if err := h.store.PutIAMPolicyJSON(saRes, authz.Policy{
		Etag: "oidc1",
		Bindings: []authz.Binding{{
			Role:    "roles/iam.serviceAccountTokenCreator",
			Members: []string{"serviceAccount:" + caller},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	alias := "/iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/" + target + ":generateIdToken"
	rec = post(alias, `{"audience":"https://service.example","includeEmail":true,"organizationNumberIncluded":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("generateIdToken status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	jwks, err := jwtutil.MarshalLabOIDCJWKS()
	if err != nil {
		t.Fatal(err)
	}
	claims, err := jwtutil.VerifyCompactRS256(resp.Token, jwks)
	if err != nil {
		t.Fatalf("verify generated token: %v", err)
	}
	saKey, err := jwtutil.LabServiceAccountSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	saJWKS, err := jwtutil.MarshalJWKS(&saKey.PublicKey, jwtutil.LabServiceAccountSigningKeyID())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jwtutil.VerifyCompactRS256(resp.Token, saJWKS); err == nil {
		t.Fatal("generateIdToken token must not verify with the service-account signing key")
	}
	if claims["iss"] != "https://accounts.google.com" || claims["aud"] != "https://service.example" {
		t.Fatalf("claims=%#v", claims)
	}
	if claims["sub"] != "oidc-target" || claims["azp"] != "oidc-target" {
		t.Fatalf("subject claims=%#v", claims)
	}
	if claims["email"] != target || claims["email_verified"] != true {
		t.Fatalf("email claims=%#v", claims)
	}
	google, _ := claims["google"].(map[string]any)
	orgNum, orgPresent := google["organization_number"]
	if !orgPresent || orgNum == nil {
		t.Fatalf("organizationNumberIncluded missing numeric google.organization_number: %#v", claims)
	}
	if n, ok := orgNum.(float64); !ok || n <= 0 {
		t.Fatalf("organization_number=%#v", orgNum)
	}
	exp, _ := claims["exp"].(float64)
	iat, _ := claims["iat"].(float64)
	if exp-iat != 3600 {
		t.Fatalf("token lifetime iat=%v exp=%v", iat, exp)
	}

	rec = post(path, `{"audience":"https://service.example"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("generateIdToken without email status=%d body=%s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	claims, err = jwtutil.VerifyCompactRS256(resp.Token, jwks)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := claims["email"]; ok {
		t.Fatalf("includeEmail=false leaked email: %#v", claims)
	}
	if _, ok := claims["google"]; ok {
		t.Fatalf("organizationNumberIncluded=false leaked google claim: %#v", claims)
	}

	if rec := post(path, `{"includeEmail":true}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing audience status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := post(path, `{not-json`); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad json status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestGenerateIdTokenOpenIdTokenCreatorAndDisabledSA(t *testing.T) {
	h := openIAM(t)
	const project = "noctaxris-gcp-local"
	caller := seedServiceAccount(t, h.store, project, "openid-caller")
	target := seedServiceAccount(t, h.store, project, "openid-target")
	if err := h.store.PutIAMPolicyJSON("projects/"+project+"/serviceAccounts/"+target, authz.Policy{
		Bindings: []authz.Binding{{
			Role:    "roles/iam.serviceAccountOpenIdTokenCreator",
			Members: []string{"serviceAccount:" + caller},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	h.setWho(caller, false)
	base := "/v1/projects/" + project + "/serviceAccounts/" + target
	post := func(action, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, base+":"+action, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.mux.ServeHTTP(rec, req)
		return rec
	}
	if rec := post("generateIdToken", `{"audience":"https://svc.example"}`); rec.Code != http.StatusOK {
		t.Fatalf("OpenIdTokenCreator generateIdToken status=%d body=%s", rec.Code, rec.Body.String())
	}
	// OpenIdTokenCreator must not grant access-token minting.
	if rec := post("generateAccessToken", `{"scope":["https://www.googleapis.com/auth/cloud-platform"]}`); rec.Code != http.StatusForbidden {
		t.Fatalf("OpenIdTokenCreator generateAccessToken status=%d body=%s", rec.Code, rec.Body.String())
	}

	h.setWho("root@"+project+".iam.gserviceaccount.com", true)
	if rec := post("disable", `{}`); rec.Code != http.StatusOK {
		t.Fatalf("disable status=%d body=%s", rec.Code, rec.Body.String())
	}
	h.setWho(caller, false)
	if rec := post("generateIdToken", `{"audience":"https://svc.example"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("disabled generateIdToken status=%d body=%s", rec.Code, rec.Body.String())
	}
}
