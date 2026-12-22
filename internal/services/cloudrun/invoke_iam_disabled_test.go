package cloudrun_test

import (
	"bytes"
	"encoding/json"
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

func TestInvokerIamDisabledSkipsInvokeCheck(t *testing.T) {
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
	createBody := `{"invokerIamDisabled":true,"template":{"containers":[{"image":"demo"}],"labResponseBody":"{\"ok\":true}"}}`
	create := httptest.NewRequest(http.MethodPost, base+"?serviceId=open", bytes.NewReader([]byte(createBody)))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, create)
	if rec.Code != http.StatusOK {
		t.Fatalf("create status=%d body=%s", rec.Code, rec.Body.String())
	}
	role, err := st.CreateCustomRole(project, "runReader", "Run reader", "", "GA", []string{"run.services.get"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutIAMPolicyJSON("projects/"+project, authz.Policy{
		Bindings: []authz.Binding{{Role: role.Name, Members: []string{"serviceAccount:" + reader}}},
	}); err != nil {
		t.Fatal(err)
	}
	root = false
	get := httptest.NewRequest(http.MethodGet, base+"/open", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, get)
	if rec.Code != http.StatusOK {
		t.Fatalf("get status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["invokerIamDisabled"] != true {
		t.Fatalf("expected invokerIamDisabled true in %#v", got)
	}
	invoke := httptest.NewRequest(http.MethodPost, base+"/open:invoke", bytes.NewReader([]byte(`{}`)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, invoke)
	if rec.Code != http.StatusOK {
		t.Fatalf("invoke without run.routes.invoke status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestKnativeServicePreservesInvokerAnnotation(t *testing.T) {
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
	if err := st.EnsureRoot(project, "root@"+project+".iam.gserviceaccount.com"); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	svc := &cloudrun.Service{
		Store:   st,
		Authz:   &authz.Evaluator{Policies: st, Roles: st},
		Invoker: compute.MockInvoker{},
	}
	svc.Mount(mux, func(*http.Request) (authn.Principal, bool) {
		return authn.Principal{Email: "root@" + project + ".iam.gserviceaccount.com", IsRoot: true}, true
	})
	base := "/apis/serving.knative.dev/v1/namespaces/" + project + "/services"
	body := `{"metadata":{"name":"kn-open"},"spec":{"template":{"metadata":{"annotations":{"run.googleapis.com/invoker-iam-disabled":"true"}},"spec":{"containers":[{"image":"demo"}]}}}}`
	req := httptest.NewRequest(http.MethodPost, base, bytes.NewReader([]byte(body)))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("knative create status=%d body=%s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, base+"/kn-open", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("knative get status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	spec, _ := got["spec"].(map[string]any)
	tpl, _ := spec["template"].(map[string]any)
	md, _ := tpl["metadata"].(map[string]any)
	ann, _ := md["annotations"].(map[string]any)
	if ann["run.googleapis.com/invoker-iam-disabled"] != "true" {
		t.Fatalf("knative annotations=%#v", ann)
	}
	req = httptest.NewRequest(http.MethodGet, "/v2/projects/"+project+"/locations/"+cloudrun.DefaultLocation+"/services/kn-open", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("v2 get status=%d body=%s", rec.Code, rec.Body.String())
	}
	var v2 map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &v2); err != nil {
		t.Fatal(err)
	}
	if v2["invokerIamDisabled"] != true {
		t.Fatalf("v2 invokerIamDisabled=%#v", v2["invokerIamDisabled"])
	}
}
