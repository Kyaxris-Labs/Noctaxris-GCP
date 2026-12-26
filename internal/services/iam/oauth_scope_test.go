package iam_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/services/iam"
)

func TestGenerateAccessTokenPersistsExplicitScopes(t *testing.T) {
	h := openIAM(t)
	const project = "noctaxris-gcp-local"
	email := seedServiceAccount(t, h.store, project, "scoped-sa")
	h.setWho("root@"+project+".iam.gserviceaccount.com", true)
	path := "/v1/projects/" + project + "/serviceAccounts/" + email + ":generateAccessToken"

	post := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.mux.ServeHTTP(rec, req)
		return rec
	}
	tokenFrom := func(rec *httptest.ResponseRecorder) string {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		token, _ := out["accessToken"].(string)
		if token == "" {
			t.Fatalf("missing accessToken: %#v", out)
		}
		return token
	}

	const storageRead = "https://www.googleapis.com/auth/devstorage.read_only"
	token := tokenFrom(post(`{"scope":["` + storageRead + `"]}`))
	scopes, found, err := h.store.LookupAccessTokenScopes(authn.HashToken(token))
	if err != nil || !found || len(scopes) != 1 || scopes[0] != storageRead {
		t.Fatalf("array scope persisted: scopes=%v found=%v err=%v", scopes, found, err)
	}

	token = tokenFrom(post(`{"scope":"https://www.googleapis.com/auth/pubsub https://www.googleapis.com/auth/logging.write"}`))
	scopes, found, err = h.store.LookupAccessTokenScopes(authn.HashToken(token))
	if err != nil || !found || len(scopes) != 2 ||
		scopes[0] != "https://www.googleapis.com/auth/pubsub" ||
		scopes[1] != "https://www.googleapis.com/auth/logging.write" {
		t.Fatalf("string scope persisted: scopes=%v found=%v err=%v", scopes, found, err)
	}

	token = tokenFrom(post(`{"scope":"https://www.googleapis.com/auth/unmapped-but-valid"}`))
	scopes, found, err = h.store.LookupAccessTokenScopes(authn.HashToken(token))
	if err != nil || !found || len(scopes) != 1 || scopes[0] != "https://www.googleapis.com/auth/unmapped-but-valid" {
		t.Fatalf("unknown valid scope persisted: scopes=%v found=%v err=%v", scopes, found, err)
	}

	rec := post(`{"scope":["not-a-scope"]}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed scope status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestOAuthJWTBearerGrantPersistsScopes(t *testing.T) {
	h := openIAM(t)
	const project = "noctaxris-gcp-local"
	email := seedServiceAccount(t, h.store, project, "jwt-scoped-sa")
	h.setWho("root@"+project+".iam.gserviceaccount.com", true)
	cred := createSACredentials(t, h, project, email)
	priv := parsePKCS8PEM(t, cred["private_key"])
	kid := cred["private_key_id"]

	assertion := func(extra map[string]any) string {
		now := time.Now().UTC()
		claims := map[string]any{
			"iss": email,
			"sub": email,
			"aud": "https://oauth2.googleapis.com/token",
			"iat": now.Unix(),
			"exp": now.Add(time.Hour).Unix(),
		}
		for k, v := range extra {
			claims[k] = v
		}
		return signSAJWTClaims(t, priv, kid, claims)
	}
	tokenFrom := func(req *http.Request) string {
		t.Helper()
		rec := httptest.NewRecorder()
		h.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("token status=%d body=%s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		token, _ := out["access_token"].(string)
		if token == "" {
			t.Fatalf("missing access_token: %#v", out)
		}
		return token
	}

	const (
		storageRead = "https://www.googleapis.com/auth/devstorage.read_only"
		pubsub      = "https://www.googleapis.com/auth/pubsub"
	)

	// Request form scope drives token scope when the assertion has no scope claim.
	form := url.Values{}
	form.Set("grant_type", iam.GrantTypeJWTBearer)
	form.Set("assertion", assertion(nil))
	form.Set("scope", storageRead)
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	token := tokenFrom(req)
	scopes, found, err := h.store.LookupAccessTokenScopes(authn.HashToken(token))
	if err != nil || !found || len(scopes) != 1 || scopes[0] != storageRead {
		t.Fatalf("form scope persisted: scopes=%v found=%v err=%v", scopes, found, err)
	}

	// JWT scope claim is used when the request omits scope.
	form = url.Values{}
	form.Set("grant_type", iam.GrantTypeJWTBearer)
	form.Set("assertion", assertion(map[string]any{"scope": pubsub}))
	req = httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	token = tokenFrom(req)
	scopes, found, err = h.store.LookupAccessTokenScopes(authn.HashToken(token))
	if err != nil || !found || len(scopes) != 1 || scopes[0] != pubsub {
		t.Fatalf("claim scope persisted: scopes=%v found=%v err=%v", scopes, found, err)
	}

	// JSON request scope array is accepted.
	body, err := json.Marshal(map[string]any{
		"grant_type": iam.GrantTypeJWTBearer,
		"assertion":  assertion(nil),
		"scope":      []string{"https://www.googleapis.com/auth/cloud-platform.read-only"},
	})
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodPost, "/oauth2/token", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	token = tokenFrom(req)
	scopes, found, err = h.store.LookupAccessTokenScopes(authn.HashToken(token))
	if err != nil || !found || len(scopes) != 1 || scopes[0] != "https://www.googleapis.com/auth/cloud-platform.read-only" {
		t.Fatalf("JSON array scope persisted: scopes=%v found=%v err=%v", scopes, found, err)
	}

	// No supplied scope keeps transcript unscoped for full compatibility.
	form = url.Values{}
	form.Set("grant_type", iam.GrantTypeJWTBearer)
	form.Set("assertion", assertion(nil))
	req = httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	token = tokenFrom(req)
	if scopes, found, err := h.store.LookupAccessTokenScopes(authn.HashToken(token)); err != nil || found || len(scopes) != 0 {
		t.Fatalf("unscoped token should have no stored scopes: scopes=%v found=%v err=%v", scopes, found, err)
	}

	// Malformed request scope is rejected with an OAuth invalid_scope error.
	form = url.Values{}
	form.Set("grant_type", iam.GrantTypeJWTBearer)
	form.Set("assertion", assertion(nil))
	form.Set("scope", "not-a-scope")
	req = httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_scope") {
		t.Fatalf("malformed request scope status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Malformed JWT scope claim is rejected as invalid_grant (existing behavior).
	form = url.Values{}
	form.Set("grant_type", iam.GrantTypeJWTBearer)
	form.Set("assertion", assertion(map[string]any{"scope": "not-a-scope"}))
	req = httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_grant") {
		t.Fatalf("malformed claim scope status=%d body=%s", rec.Code, rec.Body.String())
	}
}
