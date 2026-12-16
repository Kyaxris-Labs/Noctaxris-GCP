package cloudrun_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/compute"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/services/cloudrun"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

func TestInvokeAllUsersAndListRequiresListPermission(t *testing.T) {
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
	const reader = "reader@example.com"
	if err := st.EnsureRoot(project, "root@"+project+".iam.gserviceaccount.com"); err != nil {
		t.Fatal(err)
	}
	root := true
	mux := http.NewServeMux()
	svc := &cloudrun.Service{
		Store:   st,
		Authz:   &authz.Evaluator{Policies: st, Roles: st},
		Invoker: compute.MockInvoker{},
	}
	svc.Mount(mux, func(*http.Request) (authn.Principal, bool) {
		if root {
			return authn.Principal{Email: "root@" + project + ".iam.gserviceaccount.com", IsRoot: true}, true
		}
		return authn.Principal{Email: reader, IsRoot: false}, true
	})
	loc := cloudrun.DefaultLocation
	base := "/v2/projects/" + project + "/locations/" + loc + "/services"
	create := httptest.NewRequest(http.MethodPost, base+"?serviceId=demo", bytes.NewReader([]byte(`{"template":{"containers":[{"image":"demo"}],"labResponseBody":"{\"ok\":true}"}}`)))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, create)
	if rec.Code != http.StatusOK {
		t.Fatalf("create status=%d body=%s", rec.Code, rec.Body.String())
	}
	role, err := st.CreateCustomRole(project, "runReader", "Run reader", "", "GA", []string{"run.services.get", "run.services.getIamPolicy"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutIAMPolicyJSON("projects/"+project, authz.Policy{
		Bindings: []authz.Binding{{Role: role.Name, Members: []string{"serviceAccount:" + reader}}},
	}); err != nil {
		t.Fatal(err)
	}
	root = false
	list := httptest.NewRequest(http.MethodGet, base, nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, list)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("list status=%d body=%s", rec.Code, rec.Body.String())
	}
	get := httptest.NewRequest(http.MethodGet, base+"/demo", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, get)
	if rec.Code != http.StatusOK {
		t.Fatalf("get status=%d body=%s", rec.Code, rec.Body.String())
	}
	policy := httptest.NewRequest(http.MethodGet, base+"/demo:getIamPolicy", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, policy)
	if rec.Code != http.StatusOK {
		t.Fatalf("getIamPolicy status=%d body=%s", rec.Code, rec.Body.String())
	}
	invoke := httptest.NewRequest(http.MethodPost, base+"/demo:invoke", bytes.NewReader([]byte(`{}`)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, invoke)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("invoke without binding status=%d body=%s", rec.Code, rec.Body.String())
	}
	name := "projects/" + project + "/locations/" + loc + "/services/demo"
	if err := st.PutIAMPolicyJSON(name, authz.Policy{
		Bindings: []authz.Binding{{Role: "roles/run.invoker", Members: []string{"allUsers"}}},
	}); err != nil {
		t.Fatal(err)
	}
	invoke = httptest.NewRequest(http.MethodPost, base+"/demo:invoke", bytes.NewReader([]byte(`{}`)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, invoke)
	if rec.Code != http.StatusOK {
		t.Fatalf("allUsers invoke status=%d body=%s", rec.Code, rec.Body.String())
	}
}
