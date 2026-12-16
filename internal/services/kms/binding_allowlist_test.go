package kms_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/services/kms"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

func TestKMSBindingAllowlist(t *testing.T) {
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
	if err := st.EnsureRoot(project, "root@noctaxris-gcp-local.iam.gserviceaccount.com"); err != nil {
		t.Fatal(err)
	}
	root := true
	mux := http.NewServeMux()
	svc := &kms.Service{Store: st, Authz: &authz.Evaluator{Policies: st}}
	svc.Mount(mux, func(*http.Request) (authn.Principal, bool) {
		if root {
			return authn.Principal{Email: "root@noctaxris-gcp-local.iam.gserviceaccount.com", IsRoot: true}, true
		}
		return authn.Principal{Email: writer, IsRoot: false}, true
	})
	loc := kms.DefaultLocation
	base := "/v1/projects/" + project + "/locations/" + loc
	ring := httptest.NewRequest(http.MethodPost, base+"/keyRings?keyRingId=lab-ring", bytes.NewReader([]byte("{}")))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, ring)
	if rec.Code != http.StatusOK {
		t.Fatalf("ring status=%d body=%s", rec.Code, rec.Body.String())
	}
	keyReq := httptest.NewRequest(http.MethodPost, base+"/keyRings/lab-ring/cryptoKeys?cryptoKeyId=lab-key", bytes.NewReader([]byte(`{"purpose":"ENCRYPT_DECRYPT"}`)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, keyReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("key status=%d body=%s", rec.Code, rec.Body.String())
	}
	keyName := "projects/" + project + "/locations/" + loc + "/keyRings/lab-ring/cryptoKeys/lab-key"
	if err := st.PutIAMPolicyJSON("projects/"+project, authz.Policy{
		Bindings: []authz.Binding{{
			Role:    "roles/iam.securityAdmin",
			Members: []string{"serviceAccount:" + writer},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceIAMBindingAllowlist(keyName, []string{"serviceAccount:suite@example.com"}); err != nil {
		t.Fatal(err)
	}
	root = false
	set := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, base+"/keyRings/lab-ring/cryptoKeys/lab-key:setIamPolicy", bytes.NewReader([]byte(body)))
		out := httptest.NewRecorder()
		mux.ServeHTTP(out, req)
		return out
	}
	denied := set(`{"policy":{"bindings":[{"role":"roles/cloudkms.cryptoKeyDecrypter","members":["serviceAccount:other@example.com"]}]}}`)
	if denied.Code != http.StatusForbidden {
		t.Fatalf("new member status=%d body=%s", denied.Code, denied.Body.String())
	}
	ok := set(`{"policy":{"bindings":[{"role":"roles/cloudkms.cryptoKeyDecrypter","members":["serviceAccount:suite@example.com"]}]}}`)
	if ok.Code != http.StatusOK {
		t.Fatalf("allowed member status=%d body=%s", ok.Code, ok.Body.String())
	}
	rewrite := set(`{"policy":{"bindings":[{"role":"roles/cloudkms.cryptoKeyDecrypter","members":["serviceAccount:suite@example.com","serviceAccount:other@example.com"]}]}}`)
	if rewrite.Code != http.StatusForbidden {
		t.Fatalf("rewrite new member status=%d body=%s", rewrite.Code, rewrite.Body.String())
	}
	root = true
	rootSet := set(`{"policy":{"bindings":[{"role":"roles/cloudkms.cryptoKeyDecrypter","members":["serviceAccount:other@example.com"]}]}}`)
	if rootSet.Code != http.StatusOK {
		t.Fatalf("root status=%d body=%s", rootSet.Code, rootSet.Body.String())
	}
}
