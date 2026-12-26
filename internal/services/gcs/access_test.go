package gcs_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
	gcshandler "github.com/Kyaxris-Labs/Noctaxris-GCP/internal/services/gcs"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

const gcsACLHost = "127.0.0.1:4588"

func openGCSServerAt(t *testing.T, dir string, key store.MasterKey) (*http.ServeMux, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(dir, "data"), key)
	if err != nil {
		t.Fatal(err)
	}
	const project = "noctaxris-gcp-local"
	const rootEmail = "root@" + project + ".iam.gserviceaccount.com"
	if err := st.EnsureRoot(project, rootEmail); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h := &gcshandler.Handler{
		Store:          st,
		Authz:          &authz.Evaluator{Policies: st},
		DefaultProject: project,
		Principal: func(*http.Request) (authn.Principal, bool) {
			return authn.Principal{Email: rootEmail, IsRoot: true}, true
		},
	}
	h.Register(mux)
	return mux, st
}

func gcsACLDo(t *testing.T, mux *http.ServeMux, method, path, body, contentType string) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest(method, path, nil)
	} else {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		if contentType == "" {
			contentType = "application/json"
		}
		req.Header.Set("Content-Type", contentType)
	}
	req.Host = gcsACLHost
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func decodeACLList(t *testing.T, rec *httptest.ResponseRecorder) (string, []map[string]any) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("list ACL: %d %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Kind  string           `json:"kind"`
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return body.Kind, body.Items
}

func aclByEntity(items []map[string]any) map[string]map[string]any {
	out := make(map[string]map[string]any, len(items))
	for _, item := range items {
		entity, _ := item["entity"].(string)
		out[entity] = item
	}
	return out
}

func TestGCSBucketAndObjectACLDefaultsAndRestartPersistence(t *testing.T) {
	dir := t.TempDir()
	key, err := store.LoadOrCreateMasterKey(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	mux, st := openGCSServerAt(t, dir, key)
	project := "noctaxris-gcp-local"
	if rec := gcsACLDo(t, mux, http.MethodPost, "/storage/v1/b?project="+project, `{"name":"acl-restart-b","location":"US"}`, ""); rec.Code != http.StatusOK {
		t.Fatalf("create bucket: %d %s", rec.Code, rec.Body.String())
	}
	rec := gcsACLDo(t, mux, http.MethodPost,
		"/upload/storage/v1/b/acl-restart-b/o?uploadType=media&name="+url.QueryEscape("dir/one.txt"),
		"payload", "text/plain")
	if rec.Code != http.StatusOK {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}
	var uploaded map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &uploaded); err != nil {
		t.Fatal(err)
	}
	generation, _ := uploaded["generation"].(string)
	if generation == "" {
		t.Fatalf("upload generation missing: %#v", uploaded)
	}

	number := store.LabProjectNumber(project)
	owners := "project-owners-" + number
	editors := "project-editors-" + number
	viewers := "project-viewers-" + number

	kind, items := decodeACLList(t, gcsACLDo(t, mux, http.MethodGet, "/storage/v1/b/acl-restart-b/acl", "", ""))
	if kind != "storage#bucketAccessControls" {
		t.Fatalf("bucket ACL kind = %q", kind)
	}
	byEntity := aclByEntity(items)
	if len(byEntity) != 3 || byEntity[owners]["role"] != "OWNER" || byEntity[editors]["role"] != "OWNER" || byEntity[viewers]["role"] != "READER" {
		t.Fatalf("bucket defaults = %#v", items)
	}

	if rec := gcsACLDo(t, mux, http.MethodPost, "/storage/v1/b/acl-restart-b/acl",
		`{"entity":"user-a@example.com","role":"writer"}`, ""); rec.Code != http.StatusOK {
		t.Fatalf("insert bucket ACL: %d %s", rec.Code, rec.Body.String())
	}
	if rec := gcsACLDo(t, mux, http.MethodPatch, "/storage/v1/b/acl-restart-b/acl/user-a@example.com",
		`{"role":"READER"}`, ""); rec.Code != http.StatusOK {
		t.Fatalf("update bucket ACL: %d %s", rec.Code, rec.Body.String())
	}
	if rec := gcsACLDo(t, mux, http.MethodDelete, "/storage/v1/b/acl-restart-b/acl/"+viewers, "", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("delete default bucket ACL: %d %s", rec.Code, rec.Body.String())
	}

	kind, items = decodeACLList(t, gcsACLDo(t, mux, http.MethodGet, "/storage/v1/b/acl-restart-b/o/"+url.PathEscape("dir/one.txt")+"/acl", "", ""))
	if kind != "storage#objectAccessControls" {
		t.Fatalf("object ACL kind = %q", kind)
	}
	byEntity = aclByEntity(items)
	if len(byEntity) != 3 || byEntity[owners]["role"] != "OWNER" || byEntity[viewers]["role"] != "READER" {
		t.Fatalf("object defaults = %#v", items)
	}
	for _, item := range items {
		if item["object"] != "dir/one.txt" || item["generation"] != generation || item["objectGeneration"] != generation {
			t.Fatalf("object ACL entry shape = %#v", item)
		}
	}
	rec = gcsACLDo(t, mux, http.MethodPost, "/storage/v1/b/acl-restart-b/o/"+url.PathEscape("dir/one.txt")+"/acl",
		`{"entity":"user-b@example.com","role":"reader"}`, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("insert object ACL: %d %s", rec.Code, rec.Body.String())
	}
	var insertedObjectACL map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &insertedObjectACL); err != nil {
		t.Fatal(err)
	}
	if insertedObjectACL["kind"] != "storage#objectAccessControl" || insertedObjectACL["role"] != "READER" ||
		insertedObjectACL["object"] != "dir/one.txt" || insertedObjectACL["generation"] != generation {
		t.Fatalf("inserted object ACL shape = %#v", insertedObjectACL)
	}
	rec = gcsACLDo(t, mux, http.MethodPatch,
		"/storage/v1/b/acl-restart-b/o/"+url.PathEscape("dir/one.txt")+"/acl/user-b@example.com",
		`{"role":"OWNER"}`, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("update object ACL: %d %s", rec.Code, rec.Body.String())
	}

	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	mux2, st2 := openGCSServerAt(t, dir, key)
	t.Cleanup(func() { _ = st2.Close() })

	_, items = decodeACLList(t, gcsACLDo(t, mux2, http.MethodGet, "/storage/v1/b/acl-restart-b/acl", "", ""))
	byEntity = aclByEntity(items)
	if len(byEntity) != 3 || byEntity["user-a@example.com"] == nil || byEntity["user-a@example.com"]["role"] != "READER" {
		t.Fatalf("bucket ACL after restart = %#v", items)
	}
	if _, ok := byEntity[viewers]; ok {
		t.Fatalf("deleted default bucket ACL returned after restart: %#v", items)
	}

	_, items = decodeACLList(t, gcsACLDo(t, mux2, http.MethodGet, "/storage/v1/b/acl-restart-b/o/"+url.PathEscape("dir/one.txt")+"/acl", "", ""))
	byEntity = aclByEntity(items)
	if len(byEntity) != 4 || byEntity["user-b@example.com"] == nil || byEntity["user-b@example.com"]["role"] != "OWNER" {
		t.Fatalf("object ACL after restart = %#v", items)
	}
	if _, ok := byEntity[viewers]; !ok {
		t.Fatalf("object default viewer lost after restart: %#v", items)
	}

	if rec := gcsACLDo(t, mux2, http.MethodDelete,
		"/storage/v1/b/acl-restart-b/o/"+url.PathEscape("dir/one.txt")+"/acl/user-b@example.com", "", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("delete object ACL after restart: %d %s", rec.Code, rec.Body.String())
	}
	if rec := gcsACLDo(t, mux2, http.MethodDelete,
		"/storage/v1/b/acl-restart-b/o/"+url.PathEscape("dir/one.txt")+"/acl/user-b@example.com", "", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("second object ACL delete: %d %s", rec.Code, rec.Body.String())
	}
}

func TestGCSACLMissingResourcesAndRouting(t *testing.T) {
	mux, _, project := openGCS(t)
	if rec := gcsACLDo(t, mux, http.MethodPost, "/storage/v1/b?project="+project, `{"name":"acl-route-b"}`, ""); rec.Code != http.StatusOK {
		t.Fatalf("create bucket: %d %s", rec.Code, rec.Body.String())
	}
	if rec := gcsACLDo(t, mux, http.MethodPost,
		"/upload/storage/v1/b/acl-route-b/o?uploadType=media&name="+url.QueryEscape("dir/normal.txt"),
		"normal-body", "text/plain"); rec.Code != http.StatusOK {
		t.Fatalf("upload normal: %d %s", rec.Code, rec.Body.String())
	}
	if rec := gcsACLDo(t, mux, http.MethodPost,
		"/upload/storage/v1/b/acl-route-b/o?uploadType=media&name=acl",
		"named-acl-body", "text/plain"); rec.Code != http.StatusOK {
		t.Fatalf("upload acl-named object: %d %s", rec.Code, rec.Body.String())
	}

	if rec := gcsACLDo(t, mux, http.MethodGet, "/storage/v1/b/missing-acl-b/acl", "", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("missing bucket ACL list: %d %s", rec.Code, rec.Body.String())
	}
	if rec := gcsACLDo(t, mux, http.MethodGet, "/storage/v1/b/missing-acl-b/o/obj.txt/acl", "", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("missing bucket object ACL list: %d %s", rec.Code, rec.Body.String())
	}
	if rec := gcsACLDo(t, mux, http.MethodGet, "/storage/v1/b/acl-route-b/o/missing.txt/acl", "", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("missing object ACL list: %d %s", rec.Code, rec.Body.String())
	}
	if rec := gcsACLDo(t, mux, http.MethodPost, "/storage/v1/b/acl-route-b/o/missing.txt/acl",
		`{"entity":"user@example.com","role":"READER"}`, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("missing object ACL insert: %d %s", rec.Code, rec.Body.String())
	}

	kind, items := decodeACLList(t, gcsACLDo(t, mux, http.MethodGet,
		"/storage/v1/b/acl-route-b/o/"+url.PathEscape("dir/normal.txt")+"/acl", "", ""))
	if kind != "storage#objectAccessControls" || len(items) != 3 {
		t.Fatalf("object ACL route = kind %q items %#v", kind, items)
	}

	rec := gcsACLDo(t, mux, http.MethodGet, "/storage/v1/b/acl-route-b/o/"+url.PathEscape("dir/normal.txt"), "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("normal object metadata read: %d %s", rec.Code, rec.Body.String())
	}
	var meta map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &meta); err != nil {
		t.Fatal(err)
	}
	if meta["name"] != "dir/normal.txt" {
		t.Fatalf("normal object metadata = %#v", meta)
	}
	rec = gcsACLDo(t, mux, http.MethodGet, "/storage/v1/b/acl-route-b/o/"+url.PathEscape("dir/normal.txt")+"?alt=media", "", "")
	if rec.Code != http.StatusOK || rec.Body.String() != "normal-body" {
		t.Fatalf("normal object media read: %d %q", rec.Code, rec.Body.String())
	}
	rec = gcsACLDo(t, mux, http.MethodGet, "/storage/v1/b/acl-route-b/o/acl", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("object literally named acl: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &meta); err != nil {
		t.Fatal(err)
	}
	if meta["name"] != "acl" {
		t.Fatalf("object named acl metadata = %#v", meta)
	}
}

func TestGCSACLEmptyAfterDeletingAllPersists(t *testing.T) {
	mux, _, project := openGCS(t)
	if rec := gcsACLDo(t, mux, http.MethodPost, "/storage/v1/b?project="+project, `{"name":"acl-empty-b"}`, ""); rec.Code != http.StatusOK {
		t.Fatalf("create bucket: %d %s", rec.Code, rec.Body.String())
	}
	_, items := decodeACLList(t, gcsACLDo(t, mux, http.MethodGet, "/storage/v1/b/acl-empty-b/acl", "", ""))
	if len(items) != 3 {
		t.Fatalf("bucket defaults = %#v", items)
	}
	for _, item := range items {
		entity, _ := item["entity"].(string)
		if rec := gcsACLDo(t, mux, http.MethodDelete, "/storage/v1/b/acl-empty-b/acl/"+entity, "", ""); rec.Code != http.StatusNoContent {
			t.Fatalf("delete %s: %d %s", entity, rec.Code, rec.Body.String())
		}
	}
	rec := gcsACLDo(t, mux, http.MethodGet, "/storage/v1/b/acl-empty-b/acl", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list after deleting all: %d %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Items == nil || len(body.Items) != 0 {
		t.Fatalf("items after deleting all = %#v (raw %s)", body.Items, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"items":[]`) {
		t.Fatalf("empty items should encode as []: %s", rec.Body.String())
	}
}
