package kms_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/services/kms"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

func TestKMSTestIamPermissionsKeyAndKeyRing(t *testing.T) {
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
	const caller = "caller@example.com"
	if err := st.EnsureRoot(project, "root@"+project+".iam.gserviceaccount.com"); err != nil {
		t.Fatal(err)
	}
	root := true
	mux := http.NewServeMux()
	svc := &kms.Service{Store: st, Authz: &authz.Evaluator{Policies: st}}
	svc.Mount(mux, func(*http.Request) (authn.Principal, bool) {
		if root {
			return authn.Principal{Email: "root@" + project + ".iam.gserviceaccount.com", IsRoot: true}, true
		}
		return authn.Principal{Email: caller}, true
	})
	loc := kms.DefaultLocation
	base := "/v1/projects/" + project + "/locations/" + loc
	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodPost, base+"/keyRings?keyRingId=perm-ring", bytes.NewReader([]byte("{}"))),
		httptest.NewRequest(http.MethodPost, base+"/keyRings/perm-ring/cryptoKeys?cryptoKeyId=perm-key", bytes.NewReader([]byte(`{"purpose":"ENCRYPT_DECRYPT"}`))),
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("setup status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	keyPath := base + "/keyRings/perm-ring/cryptoKeys/perm-key"
	ringPath := base + "/keyRings/perm-ring"
	if err := st.PutIAMPolicyJSON("projects/"+project, authz.Policy{
		Bindings: []authz.Binding{{
			Role:    "roles/cloudkms.viewer",
			Members: []string{"serviceAccount:" + caller},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	keyNameRes := "projects/" + project + "/locations/" + loc + "/keyRings/perm-ring/cryptoKeys/perm-key"
	if err := st.PutIAMPolicyJSON(keyNameRes, authz.Policy{
		Bindings: []authz.Binding{{
			Role:    "roles/cloudkms.cryptoKeyDecrypter",
			Members: []string{"serviceAccount:" + caller},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	root = false
	post := func(path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader([]byte(body)))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	rec := post(keyPath+":testIamPermissions",
		`{"permissions":["cloudkms.cryptoKeys.get","cloudkms.cryptoKeyVersions.useToDecrypt","cloudkms.cryptoKeys.setIamPolicy","cloudkms.cryptoKeyVersions.useToEncrypt"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("key testIamPermissions status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Permissions []string `json:"permissions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, p := range resp.Permissions {
		got[p] = true
	}
	if !got["cloudkms.cryptoKeys.get"] || !got["cloudkms.cryptoKeyVersions.useToDecrypt"] {
		t.Fatalf("key testIamPermissions missing grants: %#v", resp.Permissions)
	}
	if got["cloudkms.cryptoKeys.setIamPolicy"] || got["cloudkms.cryptoKeyVersions.useToEncrypt"] {
		t.Fatalf("key testIamPermissions over-granted: %#v", resp.Permissions)
	}

	rec = post(ringPath+":testIamPermissions",
		`{"permissions":["cloudkms.keyRings.get","cloudkms.keyRings.setIamPolicy"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("keyRing testIamPermissions status=%d body=%s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if len(resp.Permissions) != 1 || resp.Permissions[0] != "cloudkms.keyRings.get" {
		t.Fatalf("keyRing permissions=%#v", resp.Permissions)
	}

	// Resource-scoped getIamPolicy: viewer bound on the key can read its policy.
	rec = post(keyPath+":getIamPolicy", "{}")
	if rec.Code != http.StatusOK {
		t.Fatalf("key-scoped getIamPolicy status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = post(ringPath+":getIamPolicy", "{}")
	if rec.Code != http.StatusOK {
		t.Fatalf("keyRing getIamPolicy status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec = post(ringPath+":setIamPolicy", `{"policy":{"bindings":[]}}`); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer ring setIamPolicy status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Nonexistent resources return an empty permission set, not 404.
	rec = post(base+"/keyRings/perm-ring/cryptoKeys/missing:testIamPermissions",
		`{"permissions":["cloudkms.cryptoKeys.get"]}`)
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"permissions":[]`)) {
		t.Fatalf("missing key testIamPermissions status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = post(base+"/keyRings/missing:testIamPermissions", `{"permissions":["cloudkms.keyRings.get"]}`)
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"permissions":[]`)) {
		t.Fatalf("missing ring testIamPermissions status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec = post(keyPath+":testIamPermissions", `{not-json`); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad testIamPermissions body status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestKMSKeyRingPolicyInheritedByKeys(t *testing.T) {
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
	const caller = "ring-caller@example.com"
	if err := st.EnsureRoot(project, "root@"+project+".iam.gserviceaccount.com"); err != nil {
		t.Fatal(err)
	}
	root := true
	mux := http.NewServeMux()
	svc := &kms.Service{Store: st, Authz: &authz.Evaluator{Policies: st}}
	svc.Mount(mux, func(*http.Request) (authn.Principal, bool) {
		if root {
			return authn.Principal{Email: "root@" + project + ".iam.gserviceaccount.com", IsRoot: true}, true
		}
		return authn.Principal{Email: caller}, true
	})
	loc := kms.DefaultLocation
	base := "/v1/projects/" + project + "/locations/" + loc
	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodPost, base+"/keyRings?keyRingId=inherit-ring", bytes.NewReader([]byte("{}"))),
		httptest.NewRequest(http.MethodPost, base+"/keyRings/inherit-ring/cryptoKeys?cryptoKeyId=inherit-key", bytes.NewReader([]byte(`{"purpose":"ENCRYPT_DECRYPT"}`))),
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("setup status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	ringRes := "projects/" + project + "/locations/" + loc + "/keyRings/inherit-ring"
	if err := st.PutIAMPolicyJSON(ringRes, authz.Policy{
		Bindings: []authz.Binding{{
			Role:    "roles/cloudkms.cryptoKeyEncrypter",
			Members: []string{"serviceAccount:" + caller},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	root = false
	keyPath := base + "/keyRings/inherit-ring/cryptoKeys/inherit-key"
	plain := []byte("ring-inherited-secret")
	req := httptest.NewRequest(http.MethodPost, keyPath+":encrypt",
		bytes.NewReader([]byte(`{"plaintext":"`+base64.StdEncoding.EncodeToString(plain)+`"}`)))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("key ring inherited encrypt status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Official cryptoKeyEncrypter does not grant cryptoKeys.get.
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, keyPath, nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cryptoKeyEncrypter get key status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, keyPath+":testIamPermissions",
		bytes.NewReader([]byte(`{"permissions":["cloudkms.cryptoKeyVersions.useToEncrypt","cloudkms.cryptoKeys.get"]}`))))
	if rec.Code != http.StatusOK {
		t.Fatalf("inherited testIamPermissions status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Permissions []string `json:"permissions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Permissions) != 1 || resp.Permissions[0] != "cloudkms.cryptoKeyVersions.useToEncrypt" {
		t.Fatalf("inherited permissions=%#v", resp.Permissions)
	}
}

func TestKMSKeyRingIamPolicySetAndGet(t *testing.T) {
	mux, project := setupKMS(t)
	loc := kms.DefaultLocation
	base := "/v1/projects/" + project + "/locations/" + loc + "/keyRings"
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, base+"?keyRingId=ring-iam", bytes.NewReader([]byte("{}"))))
	if rec.Code != http.StatusOK {
		t.Fatalf("create ring status=%d body=%s", rec.Code, rec.Body.String())
	}
	ring := base + "/ring-iam"
	body := `{"policy":{"etag":"ACAB","bindings":[{"role":"roles/cloudkms.cryptoKeyDecrypter","members":["serviceAccount:a@b.c"]}]}}`
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, ring+":setIamPolicy", bytes.NewReader([]byte(body))))
	if rec.Code != http.StatusOK {
		t.Fatalf("keyRing setIamPolicy status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, ring+":getIamPolicy", bytes.NewReader([]byte("{}"))))
	if rec.Code != http.StatusOK {
		t.Fatalf("keyRing getIamPolicy status=%d body=%s", rec.Code, rec.Body.String())
	}
	var pol map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &pol); err != nil {
		t.Fatal(err)
	}
	if bindings, _ := pol["bindings"].([]any); len(bindings) != 1 {
		t.Fatalf("keyRing policy=%#v", pol)
	}
}
