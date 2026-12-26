package kms_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/services/kms"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

func TestKMSPreserveBaselineBindings(t *testing.T) {
	t.Setenv("NOCTAXRIS_GCP_KMS_PRESERVE_BINDINGS", "1")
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
	base := "/v1/projects/" + project + "/locations/" + kms.DefaultLocation
	req := httptest.NewRequest(http.MethodPost, base+"/keyRings?keyRingId=preserve-ring", bytes.NewReader([]byte("{}")))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ring status=%d body=%s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodPost, base+"/keyRings/preserve-ring/cryptoKeys?cryptoKeyId=preserve-key", bytes.NewReader([]byte(`{"purpose":"ENCRYPT_DECRYPT"}`)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("key status=%d body=%s", rec.Code, rec.Body.String())
	}
	keyName := "projects/" + project + "/locations/" + kms.DefaultLocation + "/keyRings/preserve-ring/cryptoKeys/preserve-key"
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
	set := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, base+"/keyRings/preserve-ring/cryptoKeys/preserve-key:setIamPolicy", bytes.NewReader([]byte(body)))
		out := httptest.NewRecorder()
		mux.ServeHTTP(out, req)
		return out
	}
	baseline := `{"policy":{"bindings":[{"role":"roles/cloudkms.cryptoKeyEncrypter","members":["serviceAccount:switch@example.com"]}]}}`
	if rec := set(baseline); rec.Code != http.StatusOK {
		t.Fatalf("baseline write status=%d body=%s", rec.Code, rec.Body.String())
	}

	root = false
	drop := set(`{"policy":{"bindings":[{"role":"roles/cloudkms.cryptoKeyDecrypter","members":["serviceAccount:suite@example.com"]}]}}`)
	if drop.Code != http.StatusBadRequest || !strings.Contains(drop.Body.String(), "FAILED_PRECONDITION") {
		t.Fatalf("dropping baseline status=%d body=%s", drop.Code, drop.Body.String())
	}
	readDrop, _, readErr := st.GetIAMPolicyJSON(keyName)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !strings.Contains(string(readDrop), "serviceAccount:switch@example.com") {
		t.Fatalf("refused write changed baseline policy: %s", string(readDrop))
	}
	added := set(`{"policy":{"bindings":[{"role":"roles/cloudkms.cryptoKeyEncrypter","members":["serviceAccount:switch@example.com"]},{"role":"roles/cloudkms.cryptoKeyDecrypter","members":["serviceAccount:suite@example.com"]}]}}`)
	if added.Code != http.StatusOK {
		t.Fatalf("preserving baseline with new member status=%d body=%s", added.Code, added.Body.String())
	}
	removedAdded := set(`{"policy":{"bindings":[{"role":"roles/cloudkms.cryptoKeyEncrypter","members":["serviceAccount:switch@example.com"]}]}}`)
	if removedAdded.Code != http.StatusOK {
		t.Fatalf("removing non-baseline member status=%d body=%s", removedAdded.Code, removedAdded.Body.String())
	}
}
