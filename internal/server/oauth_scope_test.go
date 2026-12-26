package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/server"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

func newScopeTestServer(t *testing.T) (*server.Server, config.Config, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	key, err := store.LoadOrCreateMasterKey(filepath.Join(dir, "secrets", "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "data"), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := config.Config{
		ListenAddr:         "127.0.0.1:0",
		DataRoot:           filepath.Join(dir, "data"),
		RootServiceAccount: "root@noctaxris-gcp-local.iam.gserviceaccount.com",
		RootAccessToken:    "scope-root-token",
		ProjectID:          "noctaxris-gcp-local",
	}
	if err := st.EnsureRoot(cfg.ProjectID, cfg.RootServiceAccount); err != nil {
		t.Fatal(err)
	}
	return server.New(cfg, st, nil), cfg, st
}

func putScopeToken(t *testing.T, st *store.Store, token, email string, scopes []string) {
	t.Helper()
	if err := st.PutAccessTokenWithScopes(authn.HashToken(token), email, time.Now().UTC().Add(time.Hour), scopes); err != nil {
		t.Fatalf("put scoped token: %v", err)
	}
}

func requestWithAuth(srv *server.Server, method, path, body, authHeader string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func errorStatusOf(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode error body: %v body=%s", err, rec.Body.String())
	}
	errObj, _ := body["error"].(map[string]any)
	status, _ := errObj["status"].(string)
	return status
}

func TestScopedStorageReadOnlyAllowsReadsDeniesWrites(t *testing.T) {
	srv, cfg, st := newScopeTestServer(t)
	rootAuth := "Bearer " + cfg.RootAccessToken

	rec := requestWithAuth(srv, http.MethodPost, "/storage/v1/b?project="+cfg.ProjectID, `{"name":"scoped-bucket"}`, rootAuth)
	if rec.Code != http.StatusOK {
		t.Fatalf("create bucket status=%d body=%s", rec.Code, rec.Body.String())
	}

	const storageReadOnly = "https://www.googleapis.com/auth/devstorage.read_only"
	putScopeToken(t, st, "ro-token", cfg.RootServiceAccount, []string{storageReadOnly})

	for _, auth := range []string{"Bearer ro-token", "bearer ro-token"} {
		rec = requestWithAuth(srv, http.MethodGet, "/storage/v1/b/scoped-bucket", "", auth)
		if rec.Code != http.StatusOK {
			t.Fatalf("read with %q status=%d body=%s", auth, rec.Code, rec.Body.String())
		}
	}
	rec = requestWithAuth(srv, http.MethodGet, "/storage/v1/b/scoped-bucket?access_token=ro-token", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("query access_token read status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = requestWithAuth(srv, http.MethodGet, "/storage/v1/b?project="+cfg.ProjectID, "", "Bearer ro-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("list buckets status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = requestWithAuth(srv, http.MethodPost, "/storage/v1/b?project="+cfg.ProjectID, `{"name":"denied-bucket"}`, "Bearer ro-token")
	if rec.Code != http.StatusForbidden || errorStatusOf(t, rec) != "PERMISSION_DENIED" {
		t.Fatalf("read-only create status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "insufficient authentication scopes") {
		t.Fatalf("read-only deny message=%s", rec.Body.String())
	}
	rec = requestWithAuth(srv, http.MethodPost, "/upload/storage/v1/b/scoped-bucket/o?uploadType=media&name=x.txt", "data", "Bearer ro-token")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("read-only upload status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = requestWithAuth(srv, http.MethodDelete, "/storage/v1/b/scoped-bucket", "", "Bearer ro-token")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("read-only delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = requestWithAuth(srv, http.MethodPost, "/storage/v1/b?project="+cfg.ProjectID+"&access_token=ro-token", `{"name":"denied-query-bucket"}`, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("query access_token write status=%d body=%s", rec.Code, rec.Body.String())
	}

	putScopeToken(t, st, "wo-token", cfg.RootServiceAccount, []string{"https://www.googleapis.com/auth/devstorage.write_only"})
	rec = requestWithAuth(srv, http.MethodGet, "/storage/v1/b/scoped-bucket", "", "Bearer wo-token")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("write-only GET status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = requestWithAuth(srv, http.MethodPost, "/storage/v1/b?project="+cfg.ProjectID, `{"name":"write-only-bucket"}`, "Bearer wo-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("write-only create status=%d body=%s", rec.Code, rec.Body.String())
	}

	putScopeToken(t, st, "ro-platform-token", cfg.RootServiceAccount, []string{"https://www.googleapis.com/auth/cloud-platform.read-only"})
	rec = requestWithAuth(srv, http.MethodGet, "/storage/v1/b/scoped-bucket", "", "Bearer ro-platform-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("cloud read-only GET status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = requestWithAuth(srv, http.MethodPost, "/storage/v1/b?project="+cfg.ProjectID, `{"name":"denied-platform-bucket"}`, "Bearer ro-platform-token")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cloud read-only create status=%d body=%s", rec.Code, rec.Body.String())
	}

	putScopeToken(t, st, "platform-token", cfg.RootServiceAccount, []string{"https://www.googleapis.com/auth/cloud-platform"})
	rec = requestWithAuth(srv, http.MethodPost, "/storage/v1/b?project="+cfg.ProjectID, `{"name":"platform-bucket"}`, "Bearer platform-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("cloud-platform create status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestServiceSpecificScopeDeniesUnrelatedService(t *testing.T) {
	srv, cfg, st := newScopeTestServer(t)
	rootAuth := "Bearer " + cfg.RootAccessToken
	const project = "noctaxris-gcp-local"

	rec := requestWithAuth(srv, http.MethodPost, "/storage/v1/b?project="+cfg.ProjectID, `{"name":"scoped-bucket"}`, rootAuth)
	if rec.Code != http.StatusOK {
		t.Fatalf("create bucket status=%d body=%s", rec.Code, rec.Body.String())
	}
	putScopeToken(t, st, "pubsub-token", cfg.RootServiceAccount, []string{"https://www.googleapis.com/auth/pubsub"})
	rec = requestWithAuth(srv, http.MethodGet, "/v1/projects/"+project+"/topics", "", "Bearer pubsub-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("pubsub token topics status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = requestWithAuth(srv, http.MethodGet, "/storage/v1/b/scoped-bucket", "", "Bearer pubsub-token")
	if rec.Code != http.StatusForbidden || errorStatusOf(t, rec) != "PERMISSION_DENIED" {
		t.Fatalf("pubsub token storage status=%d body=%s", rec.Code, rec.Body.String())
	}

	putScopeToken(t, st, "storage-token", cfg.RootServiceAccount, []string{"https://www.googleapis.com/auth/devstorage.read_only"})
	rec = requestWithAuth(srv, http.MethodGet, "/v1/projects/"+project+"/topics", "", "Bearer storage-token")
	if rec.Code != http.StatusForbidden || errorStatusOf(t, rec) != "PERMISSION_DENIED" {
		t.Fatalf("storage token pubsub status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = requestWithAuth(srv, http.MethodGet, "/storage/v1/b/scoped-bucket", "", "Bearer storage-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("storage token storage status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestUnscopedAndRootTokensRemainFull(t *testing.T) {
	srv, cfg, st := newScopeTestServer(t)
	const project = "noctaxris-gcp-local"
	rootAuth := "Bearer " + cfg.RootAccessToken

	rec := requestWithAuth(srv, http.MethodGet, "/v3/projects/"+project, "", rootAuth)
	if rec.Code != http.StatusOK {
		t.Fatalf("root project get status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = requestWithAuth(srv, http.MethodPost, "/storage/v1/b?project="+cfg.ProjectID, `{"name":"root-bucket"}`, rootAuth)
	if rec.Code != http.StatusOK {
		t.Fatalf("root create bucket status=%d body=%s", rec.Code, rec.Body.String())
	}

	if err := st.PutAccessToken(authn.HashToken("legacy-unscoped-token"), cfg.RootServiceAccount, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	rec = requestWithAuth(srv, http.MethodGet, "/v3/projects/"+project, "", "Bearer legacy-unscoped-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("unscoped project get status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = requestWithAuth(srv, http.MethodPost, "/storage/v1/b?project="+cfg.ProjectID, `{"name":"legacy-bucket"}`, "Bearer legacy-unscoped-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("unscoped create bucket status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = requestWithAuth(srv, http.MethodGet, "/storage/v1/b/root-bucket", "", "Bearer legacy-unscoped-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("unscoped get bucket status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestUnknownAndMalformedScopeTokensFailClosed(t *testing.T) {
	srv, cfg, st := newScopeTestServer(t)
	const project = "noctaxris-gcp-local"
	rootAuth := "Bearer " + cfg.RootAccessToken

	rec := requestWithAuth(srv, http.MethodPost, "/storage/v1/b?project="+cfg.ProjectID, `{"name":"scoped-bucket"}`, rootAuth)
	if rec.Code != http.StatusOK {
		t.Fatalf("create bucket status=%d body=%s", rec.Code, rec.Body.String())
	}

	for name, scopes := range map[string][]string{
		"unknown":   {"https://www.googleapis.com/auth/unmapped-api"},
		"malformed": {"not-a-scope"},
		"openid":    {"openid"},
	} {
		t.Run(name, func(t *testing.T) {
			token := name + "-token"
			putScopeToken(t, st, token, cfg.RootServiceAccount, scopes)
			rec := requestWithAuth(srv, http.MethodGet, "/v3/projects/"+project, "", "Bearer "+token)
			if rec.Code != http.StatusForbidden || errorStatusOf(t, rec) != "PERMISSION_DENIED" {
				t.Fatalf("%s project get status=%d body=%s", name, rec.Code, rec.Body.String())
			}
			rec = requestWithAuth(srv, http.MethodGet, "/storage/v1/b/scoped-bucket", "", "Bearer "+token)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s storage get status=%d body=%s", name, rec.Code, rec.Body.String())
			}
		})
	}

	putScopeToken(t, st, "ro-platform", cfg.RootServiceAccount, []string{"https://www.googleapis.com/auth/cloud-platform.read-only"})
	rec = requestWithAuth(srv, http.MethodGet, "/v3/projects/"+project, "", "Bearer ro-platform")
	if rec.Code != http.StatusOK {
		t.Fatalf("read-only platform project get status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = requestWithAuth(srv, http.MethodPost, "/storage/v1/b?project="+cfg.ProjectID, `{"name":"read-only-denied"}`, "Bearer ro-platform")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("read-only platform create status=%d body=%s", rec.Code, rec.Body.String())
	}

	// CORS preflight and public paths stay outside scope enforcement.
	preflight := httptest.NewRequest(http.MethodOptions, "/storage/v1/b", nil)
	preflight.Header.Set("Origin", "https://console.example")
	preflight.Header.Set("Access-Control-Request-Method", "POST")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, preflight)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("preflight status=%d body=%s", rec.Code, rec.Body.String())
	}

	// A query access_token is subject to the same scope checks.
	rec = requestWithAuth(srv, http.MethodGet, "/v3/projects/"+project+"?access_token="+url.QueryEscape("ro-platform"), "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("query token read status=%d body=%s", rec.Code, rec.Body.String())
	}
}
