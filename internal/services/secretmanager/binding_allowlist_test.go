package secretmanager_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/jwtutil"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/services/secretmanager"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

func TestSecretBindingAllowlistAndOIDCPrincipal(t *testing.T) {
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
	const project = "noctaxris-gcp-local"
	const writer = "writer@example.com"
	const oidcEmail = "oidc-reader@example.com"
	if err := st.EnsureRoot(project, "root@noctaxris-gcp-local.iam.gserviceaccount.com"); err != nil {
		t.Fatal(err)
	}
	mode := "root"
	auth := &authn.Authenticator{Tokens: st}
	mux := http.NewServeMux()
	svc := &secretmanager.Service{
		Store:          st,
		Authz:          &authz.Evaluator{Policies: st},
		DefaultProject: project,
		HTTPPrincipal: func(r *http.Request) (authn.Principal, bool) {
			if mode == "root" {
				return authn.Principal{Email: "root@noctaxris-gcp-local.iam.gserviceaccount.com", IsRoot: true}, true
			}
			if mode == "writer" {
				return authn.Principal{Email: writer, IsRoot: false}, true
			}
			p, err := auth.AuthenticateRequest(r)
			if err != nil {
				return authn.Principal{}, false
			}
			return p, true
		},
	}
	svc.RegisterREST(mux)

	create := httptest.NewRequest(http.MethodPost, "/v1/projects/"+project+"/secrets?secretId=payroll", bytes.NewReader([]byte(`{"replication":{"automatic":{}}}`)))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, create)
	if rec.Code != http.StatusOK {
		t.Fatalf("create status=%d body=%s", rec.Code, rec.Body.String())
	}
	add := httptest.NewRequest(http.MethodPost, "/v1/projects/"+project+"/secrets/payroll:addVersion", bytes.NewReader([]byte(`{"payload":{"data":"YQ=="}}`)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, add)
	if rec.Code != http.StatusOK {
		t.Fatalf("addVersion status=%d body=%s", rec.Code, rec.Body.String())
	}
	secretName := "projects/" + project + "/secrets/payroll"
	if err := st.PutIAMPolicyJSON(secretName, authz.Policy{
		Bindings: []authz.Binding{{
			Role:    "roles/iam.securityAdmin",
			Members: []string{"serviceAccount:" + writer},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceIAMBindingAllowlist(secretName, []string{"serviceAccount:suite@example.com"}); err != nil {
		t.Fatal(err)
	}
	mode = "writer"
	deniedBody := `{"policy":{"bindings":[{"role":"roles/secretmanager.secretAccessor","members":["serviceAccount:` + writer + `","serviceAccount:other@example.com"]}]}}`
	denied := httptest.NewRequest(http.MethodPost, "/v1/projects/"+project+"/secrets/payroll:setIamPolicy", bytes.NewReader([]byte(deniedBody)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, denied)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("new member status=%d body=%s", rec.Code, rec.Body.String())
	}
	okBody := `{"policy":{"bindings":[{"role":"roles/iam.securityAdmin","members":["serviceAccount:` + writer + `"]},{"role":"roles/secretmanager.secretAccessor","members":["serviceAccount:suite@example.com"]}]}}`
	okReq := httptest.NewRequest(http.MethodPost, "/v1/projects/"+project+"/secrets/payroll:setIamPolicy", bytes.NewReader([]byte(okBody)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, okReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("allowed member status=%d body=%s", rec.Code, rec.Body.String())
	}
	mode = "root"
	rootBody := `{"policy":{"bindings":[{"role":"roles/secretmanager.viewer","members":["serviceAccount:` + oidcEmail + `"]}]}}`
	rootReq := httptest.NewRequest(http.MethodPost, "/v1/projects/"+project+"/secrets/payroll:setIamPolicy", bytes.NewReader([]byte(rootBody)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, rootReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("root setIamPolicy status=%d body=%s", rec.Code, rec.Body.String())
	}

	tok, err := jwtutil.SignLabOIDCRS256(map[string]any{"email": oidcEmail, "sub": oidcEmail})
	if err != nil {
		t.Fatal(err)
	}
	mode = "oidc"
	access := httptest.NewRequest(http.MethodGet, "/v1/projects/"+project+"/secrets/payroll/versions/1:access", nil)
	access.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, access)
	if rec.Code != http.StatusForbidden || bytes.Contains(rec.Body.Bytes(), []byte("UNAUTHENTICATED")) {
		t.Fatalf("oidc viewer access status=%d body=%s", rec.Code, rec.Body.String())
	}
}
