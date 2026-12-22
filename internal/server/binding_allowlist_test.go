package server_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
)

func TestBindingAllowlistRootOnly(t *testing.T) {
	const path = "/_noctaxris-gcp/lab/iamBindingAllowlist"
	if authn.IsPublicPath(path, false) || authn.IsPublicPath(path, true) {
		t.Fatal("binding allowlist must not be public")
	}
	srv, cfg, _ := openStandaloneServer(t, false)
	rec := postAllowlist(srv.Handler(), cfg.RootAccessToken, `{"resource":"projects/p/secrets/s","members":["user:a"]}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("disabled status=%d body=%s", rec.Code, rec.Body.String())
	}
	srv, cfg, st := openStandaloneServer(t, true)
	rec = postAllowlist(srv.Handler(), "not-root", `{"resource":"projects/p/secrets/s","members":["user:a"]}`)
	if rec.Code != http.StatusForbidden && rec.Code != http.StatusUnauthorized {
		t.Fatalf("non-root status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = postAllowlist(srv.Handler(), cfg.RootAccessToken, `{"resource":"projects/noctaxris-gcp-local/secrets/payroll","members":["serviceAccount:suite@example.com"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("root status=%d body=%s", rec.Code, rec.Body.String())
	}
	reject, err := st.RejectNewIAMMembers("projects/noctaxris-gcp-local/secrets/payroll", false, authz.Policy{
		Bindings: []authz.Binding{{Role: "roles/secretmanager.secretAccessor", Members: []string{"user:other"}}},
	})
	if err != nil || !reject {
		t.Fatalf("reject=%v err=%v", reject, err)
	}
	const secret = "projects/noctaxris-gcp-local/secrets/payroll"
	if err := st.PutIAMPolicyJSON(secret, authz.Policy{Bindings: []authz.Binding{
		{Role: "projects/noctaxris-gcp-local/roles/rotation_live", Members: []string{"serviceAccount:clerk@example.com"}},
		{Role: "roles/secretmanager.secretAccessor", Members: []string{"serviceAccount:job@example.com"}},
	}}); err != nil {
		t.Fatal(err)
	}
	reject, err = st.RejectNewIAMMembers(secret, false, authz.Policy{Bindings: []authz.Binding{
		{Role: "projects/noctaxris-gcp-local/roles/rotation_live", Members: []string{"serviceAccount:clerk@example.com"}},
		{Role: "roles/secretmanager.secretAccessor", Members: []string{
			"serviceAccount:job@example.com",
			"serviceAccount:clerk@example.com",
		}},
	}})
	if err != nil || !reject {
		t.Fatalf("self-grant on second binding reject=%v err=%v", reject, err)
	}
	reject, err = st.RejectNewIAMMembers(secret, false, authz.Policy{Bindings: []authz.Binding{
		{Role: "projects/noctaxris-gcp-local/roles/rotation_live", Members: []string{"serviceAccount:clerk@example.com"}},
		{Role: "roles/secretmanager.secretAccessor", Members: []string{
			"serviceAccount:job@example.com",
			"serviceAccount:suite@example.com",
		}},
	}})
	if err != nil || reject {
		t.Fatalf("allowlisted suite on accessor reject=%v err=%v", reject, err)
	}
}

func postAllowlist(h http.Handler, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/_noctaxris-gcp/lab/iamBindingAllowlist", strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}
