package firestore_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"cloud.google.com/go/firestore/apiv1/firestorepb"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
	fsvc "github.com/Kyaxris-Labs/Noctaxris-GCP/internal/services/firestore"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type restTestEnv struct {
	store *store.Store
	key   store.MasterKey
	root  string
	mux   *http.ServeMux
}

func newRestTestEnv(t *testing.T) *restTestEnv {
	t.Helper()
	dir := t.TempDir()
	key, err := store.LoadOrCreateMasterKey(filepath.Join(dir, "secrets", "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "data")
	st, err := store.Open(root, key)
	if err != nil {
		t.Fatal(err)
	}
	project := "noctaxris-gcp-local"
	rootSA := "root@" + project + ".iam.gserviceaccount.com"
	if err := st.EnsureRoot(project, rootSA); err != nil {
		t.Fatal(err)
	}
	env := &restTestEnv{
		store: st,
		key:   key,
		root:  root,
		mux:   mountRESTForPrincipal(t, st, authn.Principal{Email: rootSA, IsRoot: true}),
	}
	t.Cleanup(func() { _ = st.Close() })
	return env
}

func mountRESTForPrincipal(t *testing.T, st *store.Store, p authn.Principal) *http.ServeMux {
	t.Helper()
	mux := http.NewServeMux()
	svc := &fsvc.Service{Store: st, Authz: &authz.Evaluator{Policies: st}}
	svc.MountREST(mux, func(*http.Request) (authn.Principal, bool) { return p, true })
	return mux
}

func doREST(t *testing.T, mux *http.ServeMux, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest(method, path, nil)
	} else {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func decodeJSONMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode body %q: %v", rec.Body.String(), err)
	}
	return out
}

func TestNamedDatabaseRESTDocumentLifecycle(t *testing.T) {
	env := newRestTestEnv(t)
	const project = "noctaxris-gcp-local"
	base := "/v1/projects/" + project

	rec := doREST(t, env.mux, http.MethodGet, base+"/databases", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list databases status=%d body=%s", rec.Code, rec.Body.String())
	}
	var list struct {
		Databases []map[string]any `json:"databases"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Databases) != 1 || list.Databases[0]["name"] != "projects/"+project+"/databases/(default)" {
		t.Fatalf("initial databases=%#v", list.Databases)
	}

	// Invalid database ids are rejected before data-plane operations.
	for _, bad := range []string{"bad.id", "bad id", strings.Repeat("a", 64), "(other)"} {
		escaped := url.PathEscape(bad)
		rec := doREST(t, env.mux, http.MethodPost,
			base+"/databases/"+escaped+"/documents/notes?documentId=n1",
			`{"fields":{"label":{"stringValue":"x"}}}`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad database %q create status=%d body=%s", bad, rec.Code, rec.Body.String())
		}
		rec = doREST(t, env.mux, http.MethodGet, base+"/databases/"+escaped, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad database %q get status=%d body=%s", bad, rec.Code, rec.Body.String())
		}
	}

	// Named database document create, get, patch, list.
	namedDoc := "projects/" + project + "/databases/analytics-db/documents/notes/n1"
	rec = doREST(t, env.mux, http.MethodPost,
		base+"/databases/analytics-db/documents/notes?documentId=n1",
		`{"fields":{"label":{"stringValue":"named"}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("named create status=%d body=%s", rec.Code, rec.Body.String())
	}
	created := decodeJSONMap(t, rec)
	if created["name"] != namedDoc {
		t.Fatalf("named create name=%#v", created["name"])
	}

	rec = doREST(t, env.mux, http.MethodPost,
		base+"/databases/(default)/documents/notes?documentId=n1",
		`{"fields":{"label":{"stringValue":"default"}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("default create status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doREST(t, env.mux, http.MethodPost,
		base+"/databases/(default)/documents/secrets?documentId=s1",
		`{"fields":{"label":{"stringValue":"secret"}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("default secret create status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = doREST(t, env.mux, http.MethodGet, base+"/databases/analytics-db/documents/notes/n1", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("named get status=%d body=%s", rec.Code, rec.Body.String())
	}
	got := decodeJSONMap(t, rec)
	if got["name"] != namedDoc {
		t.Fatalf("named get name=%#v", got["name"])
	}
	fields, _ := got["fields"].(map[string]any)
	label, _ := fields["label"].(map[string]any)
	if label["stringValue"] != "named" {
		t.Fatalf("named get fields=%#v", got["fields"])
	}

	rec = doREST(t, env.mux, http.MethodPatch, base+"/databases/analytics-db/documents/notes/n1",
		`{"fields":{"label":{"stringValue":"patched"}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("named patch status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = doREST(t, env.mux, http.MethodGet, base+"/databases/analytics-db/documents/notes", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("named collection list status=%d body=%s", rec.Code, rec.Body.String())
	}
	var collectionList struct {
		Documents []map[string]any `json:"documents"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &collectionList); err != nil {
		t.Fatal(err)
	}
	if len(collectionList.Documents) != 1 || collectionList.Documents[0]["name"] != namedDoc {
		t.Fatalf("named collection docs=%#v", collectionList.Documents)
	}

	// Commit update + delete against the named database.
	commitBody := `{"writes":[
		{"update":{"name":"` + "projects/" + project + "/databases/analytics-db/documents/notes/n2" + `","fields":{"label":{"stringValue":"committed"}}}},
		{"delete":"` + namedDoc + `"}
	]}`
	rec = doREST(t, env.mux, http.MethodPost, base+"/databases/analytics-db/documents:commit", commitBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("named commit status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doREST(t, env.mux, http.MethodGet, base+"/databases/analytics-db/documents/notes/n2", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("named commit get status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doREST(t, env.mux, http.MethodGet, base+"/databases/analytics-db/documents/notes/n1", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("named deleted get status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Commit rejects a document path from another database.
	crossCommit := `{"writes":[{"update":{"name":"` + "projects/" + project + "/databases/(default)/documents/notes/cross" + `","fields":{}}}]}`
	rec = doREST(t, env.mux, http.MethodPost, base+"/databases/analytics-db/documents:commit", crossCommit)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("cross-database commit status=%d body=%s", rec.Code, rec.Body.String())
	}

	// batchGet named database.
	batchBody := `{"documents":["projects/` + project + `/databases/analytics-db/documents/notes/n2","projects/` + project + `/databases/analytics-db/documents/notes/missing"]}`
	rec = doREST(t, env.mux, http.MethodPost, base+"/databases/analytics-db/documents:batchGet", batchBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("named batchGet status=%d body=%s", rec.Code, rec.Body.String())
	}
	var batchOut []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &batchOut); err != nil {
		t.Fatal(err)
	}
	if len(batchOut) != 2 || batchOut[0]["found"] == nil || batchOut[1]["missing"] == nil {
		t.Fatalf("named batchGet=%#v", batchOut)
	}
	crossBatch := `{"documents":["projects/` + project + `/databases/(default)/documents/notes/n1"]}`
	rec = doREST(t, env.mux, http.MethodPost, base+"/databases/analytics-db/documents:batchGet", crossBatch)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("cross-database batchGet status=%d body=%s", rec.Code, rec.Body.String())
	}

	// runQuery is scoped to the named database.
	rec = doREST(t, env.mux, http.MethodPost, base+"/databases/analytics-db/documents:runQuery",
		`{"structuredQuery":{"from":[{"collectionId":"notes"}]}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("named runQuery status=%d body=%s", rec.Code, rec.Body.String())
	}
	var queryOut []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &queryOut); err != nil {
		t.Fatal(err)
	}
	if len(queryOut) != 1 {
		t.Fatalf("named runQuery results=%#v", queryOut)
	}
	docMap, _ := queryOut[0]["document"].(map[string]any)
	if docMap["name"] != "projects/"+project+"/databases/analytics-db/documents/notes/n2" {
		t.Fatalf("named runQuery doc=%#v", docMap)
	}

	// listCollectionIds is scoped to the named database.
	rec = doREST(t, env.mux, http.MethodPost, base+"/databases/analytics-db/documents:listCollectionIds", `{}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("named listCollectionIds status=%d body=%s", rec.Code, rec.Body.String())
	}
	var idsOut struct {
		CollectionIDs []string `json:"collectionIds"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &idsOut); err != nil {
		t.Fatal(err)
	}
	if len(idsOut.CollectionIDs) != 1 || idsOut.CollectionIDs[0] != "notes" {
		t.Fatalf("named collectionIds=%#v", idsOut.CollectionIDs)
	}

	// Database list/get now expose the persisted named database.
	rec = doREST(t, env.mux, http.MethodGet, base+"/databases", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list databases after write status=%d body=%s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Databases) != 2 || list.Databases[0]["name"] != "projects/"+project+"/databases/(default)" ||
		list.Databases[1]["name"] != "projects/"+project+"/databases/analytics-db" {
		t.Fatalf("databases after write=%#v", list.Databases)
	}
	rec = doREST(t, env.mux, http.MethodGet, base+"/databases/analytics-db", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("get named database status=%d body=%s", rec.Code, rec.Body.String())
	}
	if decodeJSONMap(t, rec)["name"] != "projects/"+project+"/databases/analytics-db" {
		t.Fatalf("get named database body=%s", rec.Body.String())
	}
	rec = doREST(t, env.mux, http.MethodGet, base+"/databases/(default)", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("get default database status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doREST(t, env.mux, http.MethodGet, base+"/databases/missing-db", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("get missing database status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Admin-style create returns an Operation and requires datastore.databases.create.
	rec = doREST(t, env.mux, http.MethodPost, base+"/databases?databaseId=tenant_1",
		`{"locationId":"eur3","type":"FIRESTORE_NATIVE"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create database status=%d body=%s", rec.Code, rec.Body.String())
	}
	createdDB := decodeJSONMap(t, rec)
	if createdDB["done"] != true {
		t.Fatalf("create database operation=%#v", createdDB)
	}
	response, _ := createdDB["response"].(map[string]any)
	if response["name"] != "projects/"+project+"/databases/tenant_1" || response["locationId"] != "eur3" {
		t.Fatalf("create database response=%#v", response)
	}
	rec = doREST(t, env.mux, http.MethodGet, base+"/databases/tenant_1", "")
	if rec.Code != http.StatusOK || decodeJSONMap(t, rec)["locationId"] != "eur3" {
		t.Fatalf("get created database status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doREST(t, env.mux, http.MethodPost, base+"/databases?databaseId=tenant_1", `{}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate create database status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doREST(t, env.mux, http.MethodPost, base+"/databases?databaseId=bad.id", `{}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid create database status=%d body=%s", rec.Code, rec.Body.String())
	}

	denyMux := mountRESTForPrincipal(t, env.store, authn.Principal{Email: "nobody@example.com", IsRoot: false})
	rec = doREST(t, denyMux, http.MethodPost, base+"/databases?databaseId=denied-db", `{}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("create database without permission status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestNamedDatabaseMetadataPersistsAcrossStoreReopen(t *testing.T) {
	dir := t.TempDir()
	key, err := store.LoadOrCreateMasterKey(filepath.Join(dir, "secrets", "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "data")
	const project = "noctaxris-gcp-local"
	rootSA := "root@" + project + ".iam.gserviceaccount.com"
	rootPrincipal := authn.Principal{Email: rootSA, IsRoot: true}

	st, err := store.Open(root, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureRoot(project, rootSA); err != nil {
		t.Fatal(err)
	}
	mux := mountRESTForPrincipal(t, st, rootPrincipal)
	rec := doREST(t, mux, http.MethodPost,
		"/v1/projects/"+project+"/databases/analytics-db/documents/notes?documentId=n1",
		`{"fields":{"label":{"stringValue":"persisted"}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create named doc status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doREST(t, mux, http.MethodGet, "/v1/projects/"+project+"/databases/analytics-db", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("get named database status=%d body=%s", rec.Code, rec.Body.String())
	}
	before := decodeJSONMap(t, rec)
	uid, _ := before["uid"].(string)
	createTime, _ := before["createTime"].(string)
	if uid == "" || createTime == "" {
		t.Fatalf("database metadata=%#v", before)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := store.Open(root, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	mux = mountRESTForPrincipal(t, reopened, rootPrincipal)
	rec = doREST(t, mux, http.MethodGet, "/v1/projects/"+project+"/databases", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("reopened list databases status=%d body=%s", rec.Code, rec.Body.String())
	}
	var list struct {
		Databases []map[string]any `json:"databases"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Databases) != 2 || list.Databases[1]["name"] != "projects/"+project+"/databases/analytics-db" {
		t.Fatalf("reopened databases=%#v", list.Databases)
	}
	rec = doREST(t, mux, http.MethodGet, "/v1/projects/"+project+"/databases/analytics-db", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("reopened get database status=%d body=%s", rec.Code, rec.Body.String())
	}
	after := decodeJSONMap(t, rec)
	if after["uid"] != uid || after["createTime"] != createTime {
		t.Fatalf("reopened metadata changed: before=%#v after=%#v", before, after)
	}
	rec = doREST(t, mux, http.MethodGet,
		"/v1/projects/"+project+"/databases/analytics-db/documents/notes/n1", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("reopened get document status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestNamedDatabaseGRPCCRUDCommitAndPathValidation(t *testing.T) {
	client, st, cleanup := startFirestore(t)
	defer cleanup()
	ctx := authCtx("test-root-token")
	const project = "noctaxris-gcp-local"
	namedDB := "projects/" + project + "/databases/tenant-a"
	namedParent := namedDB + "/documents"
	defaultDB := "projects/" + project + "/databases/(default)"
	defaultParent := defaultDB + "/documents"

	created, err := client.CreateDocument(ctx, &firestorepb.CreateDocumentRequest{
		Parent:       namedParent,
		CollectionId: "items",
		DocumentId:   "a1",
		Document: &firestorepb.Document{
			Fields: map[string]*firestorepb.Value{
				"v": {ValueType: &firestorepb.Value_StringValue{StringValue: "one"}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	wantName := namedParent + "/items/a1"
	if created.GetName() != wantName {
		t.Fatalf("created name=%q", created.GetName())
	}
	if _, err := client.GetDocument(ctx, &firestorepb.GetDocumentRequest{Name: wantName}); err != nil {
		t.Fatalf("get named doc: %v", err)
	}
	updated, err := client.UpdateDocument(ctx, &firestorepb.UpdateDocumentRequest{
		Document: &firestorepb.Document{
			Name: wantName,
			Fields: map[string]*firestorepb.Value{
				"v": {ValueType: &firestorepb.Value_StringValue{StringValue: "two"}},
			},
		},
		UpdateMask: &firestorepb.DocumentMask{FieldPaths: []string{"v"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated.GetFields()["v"].GetStringValue() != "two" {
		t.Fatalf("updated fields=%#v", updated.GetFields())
	}

	if _, err := client.CreateDocument(ctx, &firestorepb.CreateDocumentRequest{
		Parent:       defaultParent,
		CollectionId: "items",
		DocumentId:   "a1",
		Document: &firestorepb.Document{
			Fields: map[string]*firestorepb.Value{
				"v": {ValueType: &firestorepb.Value_StringValue{StringValue: "default"}},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	defaultName := defaultParent + "/items/a1"

	listed, err := client.ListDocuments(ctx, &firestorepb.ListDocumentsRequest{
		Parent: namedParent, CollectionId: "items", PageSize: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed.GetDocuments()) != 1 || listed.GetDocuments()[0].GetName() != wantName {
		t.Fatalf("named list=%#v", listed.GetDocuments())
	}

	stream, err := client.BatchGetDocuments(ctx, &firestorepb.BatchGetDocumentsRequest{
		Database:  namedDB,
		Documents: []string{wantName, namedParent + "/items/missing"},
	})
	if err != nil {
		t.Fatal(err)
	}
	found, missing := 0, 0
	for {
		msg, err := stream.Recv()
		if err != nil {
			break
		}
		switch msg.Result.(type) {
		case *firestorepb.BatchGetDocumentsResponse_Found:
			found++
		case *firestorepb.BatchGetDocumentsResponse_Missing:
			missing++
		}
	}
	if found != 1 || missing != 1 {
		t.Fatalf("named batchGet found=%d missing=%d", found, missing)
	}

	// Cross-database document paths are rejected for BatchGet, BatchWrite, Commit.
	for _, tc := range []struct {
		name string
		req  *firestorepb.BatchGetDocumentsRequest
	}{
		{"named request default path", &firestorepb.BatchGetDocumentsRequest{Database: namedDB, Documents: []string{defaultName}}},
		{"default request named path", &firestorepb.BatchGetDocumentsRequest{Database: defaultDB, Documents: []string{wantName}}},
		{"implicit database mismatch", &firestorepb.BatchGetDocumentsRequest{Documents: []string{wantName, defaultName}}},
	} {
		s, err := client.BatchGetDocuments(ctx, tc.req)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Recv()
		if status.Code(err) != codes.InvalidArgument {
			t.Fatalf("%s: want InvalidArgument got %v", tc.name, err)
		}
	}

	_, err = client.BatchWrite(ctx, &firestorepb.BatchWriteRequest{
		Database: namedDB,
		Writes: []*firestorepb.Write{{
			Operation: &firestorepb.Write_Update{Update: &firestorepb.Document{
				Name: namedParent + "/items/b1",
				Fields: map[string]*firestorepb.Value{
					"v": {ValueType: &firestorepb.Value_StringValue{StringValue: "batch"}},
				},
			}},
			UpdateMask: &firestorepb.DocumentMask{FieldPaths: []string{"v"}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetDocument(ctx, &firestorepb.GetDocumentRequest{Name: namedParent + "/items/b1"}); err != nil {
		t.Fatalf("named BatchWrite doc: %v", err)
	}
	_, err = client.BatchWrite(ctx, &firestorepb.BatchWriteRequest{
		Database: namedDB,
		Writes: []*firestorepb.Write{{
			Operation: &firestorepb.Write_Update{Update: &firestorepb.Document{
				Name: defaultParent + "/items/cross",
				Fields: map[string]*firestorepb.Value{
					"v": {ValueType: &firestorepb.Value_StringValue{StringValue: "cross"}},
				},
			}},
		}},
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("cross-database BatchWrite want InvalidArgument got %v", err)
	}

	_, err = client.Commit(ctx, &firestorepb.CommitRequest{
		Database: namedDB,
		Writes: []*firestorepb.Write{{
			Operation: &firestorepb.Write_Update{Update: &firestorepb.Document{
				Name: namedParent + "/items/c1",
				Fields: map[string]*firestorepb.Value{
					"v": {ValueType: &firestorepb.Value_StringValue{StringValue: "commit"}},
				},
			}},
			UpdateMask: &firestorepb.DocumentMask{FieldPaths: []string{"v"}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetDocument(ctx, &firestorepb.GetDocumentRequest{Name: namedParent + "/items/c1"}); err != nil {
		t.Fatalf("named Commit doc: %v", err)
	}
	_, err = client.Commit(ctx, &firestorepb.CommitRequest{
		Database: namedDB,
		Writes: []*firestorepb.Write{{
			Operation: &firestorepb.Write_Update{Update: &firestorepb.Document{
				Name: defaultParent + "/items/cross",
				Fields: map[string]*firestorepb.Value{
					"v": {ValueType: &firestorepb.Value_StringValue{StringValue: "cross"}},
				},
			}},
		}},
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("cross-database Commit want InvalidArgument got %v", err)
	}

	// Transaction tokens bind to the named database.
	begun, err := client.BeginTransaction(ctx, &firestorepb.BeginTransactionRequest{Database: namedDB})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Commit(ctx, &firestorepb.CommitRequest{
		Database:    defaultDB,
		Transaction: begun.GetTransaction(),
		Writes: []*firestorepb.Write{{
			Operation: &firestorepb.Write_Update{Update: &firestorepb.Document{
				Name: namedParent + "/items/c2",
				Fields: map[string]*firestorepb.Value{
					"v": {ValueType: &firestorepb.Value_StringValue{StringValue: "tx"}},
				},
			}},
			UpdateMask: &firestorepb.DocumentMask{FieldPaths: []string{"v"}},
		}},
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("cross-database transaction Commit want InvalidArgument got %v", err)
	}
	if _, err := client.GetDocument(ctx, &firestorepb.GetDocumentRequest{Name: namedParent + "/items/c2"}); status.Code(err) != codes.NotFound {
		t.Fatalf("cross-database transaction write should not apply: %v", err)
	}
	if _, err := client.Commit(ctx, &firestorepb.CommitRequest{
		Database:    namedDB,
		Transaction: begun.GetTransaction(),
		Writes: []*firestorepb.Write{{
			Operation: &firestorepb.Write_Update{Update: &firestorepb.Document{
				Name: namedParent + "/items/c2",
				Fields: map[string]*firestorepb.Value{
					"v": {ValueType: &firestorepb.Value_StringValue{StringValue: "tx"}},
				},
			}},
			UpdateMask: &firestorepb.DocumentMask{FieldPaths: []string{"v"}},
		}},
	}); err != nil {
		t.Fatalf("matching database transaction Commit: %v", err)
	}
	if _, err := client.GetDocument(ctx, &firestorepb.GetDocumentRequest{Name: namedParent + "/items/c2"}); err != nil {
		t.Fatalf("named transaction doc: %v", err)
	}

	rollbackTok, err := client.BeginTransaction(ctx, &firestorepb.BeginTransactionRequest{Database: namedDB})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Rollback(ctx, &firestorepb.RollbackRequest{
		Database: defaultDB, Transaction: rollbackTok.GetTransaction(),
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("cross-database Rollback want InvalidArgument got %v", err)
	}
	if _, err := client.Rollback(ctx, &firestorepb.RollbackRequest{
		Database: namedDB, Transaction: rollbackTok.GetTransaction(),
	}); err != nil {
		t.Fatalf("matching database Rollback: %v", err)
	}

	// RunQuery and PartitionQuery work against the named database and stay isolated.
	queryStream, err := client.RunQuery(ctx, &firestorepb.RunQueryRequest{
		Parent: namedParent,
		QueryType: &firestorepb.RunQueryRequest_StructuredQuery{
			StructuredQuery: &firestorepb.StructuredQuery{
				From: []*firestorepb.StructuredQuery_CollectionSelector{{
					CollectionId: "items", AllDescendants: true,
				}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	queryCount := 0
	for {
		resp, err := queryStream.Recv()
		if err != nil {
			break
		}
		if d := resp.GetDocument(); d != nil {
			queryCount++
			if !strings.HasPrefix(d.GetName(), namedDB+"/documents/") {
				t.Fatalf("named query leaked %q", d.GetName())
			}
		}
	}
	if queryCount != 4 {
		t.Fatalf("named query count=%d", queryCount)
	}
	if _, err := client.PartitionQuery(ctx, &firestorepb.PartitionQueryRequest{
		Parent: namedParent,
		QueryType: &firestorepb.PartitionQueryRequest_StructuredQuery{
			StructuredQuery: &firestorepb.StructuredQuery{
				From: []*firestorepb.StructuredQuery_CollectionSelector{{CollectionId: "items"}},
			},
		},
	}); err != nil {
		t.Fatalf("named PartitionQuery: %v", err)
	}

	// Allowed characters include upper/lowercase, digits, hyphen, and underscore.
	if _, err := client.CreateDocument(ctx, &firestorepb.CreateDocumentRequest{
		Parent:       "projects/" + project + "/databases/Tenant_A-1/documents",
		CollectionId: "items",
		DocumentId:   "d1",
		Document:     &firestorepb.Document{Fields: map[string]*firestorepb.Value{}},
	}); err != nil {
		t.Fatalf("valid named database characters: %v", err)
	}

	// Invalid database ids are rejected with InvalidArgument across gRPC entry points.
	for _, bad := range []string{"bad.id", "bad/id", strings.Repeat("a", 64), "(other)", "bad id"} {
		badDB := "projects/" + project + "/databases/" + bad
		if _, err := client.CreateDocument(ctx, &firestorepb.CreateDocumentRequest{
			Parent:       badDB + "/documents",
			CollectionId: "items",
			DocumentId:   "x",
			Document:     &firestorepb.Document{},
		}); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("CreateDocument bad db %q got %v", bad, err)
		}
		if _, err := client.BeginTransaction(ctx, &firestorepb.BeginTransactionRequest{Database: badDB}); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("BeginTransaction bad db %q got %v", bad, err)
		}
		if _, err := client.BatchWrite(ctx, &firestorepb.BatchWriteRequest{Database: badDB}); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("BatchWrite bad db %q got %v", bad, err)
		}
		if _, err := client.Commit(ctx, &firestorepb.CommitRequest{Database: badDB}); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("Commit bad db %q got %v", bad, err)
		}
		if _, err := client.GetDocument(ctx, &firestorepb.GetDocumentRequest{Name: badDB + "/documents/items/x"}); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("GetDocument bad db %q got %v", bad, err)
		}
	}

	dbs, err := st.ListFirestoreDatabases(project)
	if err != nil {
		t.Fatal(err)
	}
	if len(dbs) != 2 || dbs[0].DatabaseID != "Tenant_A-1" || dbs[1].DatabaseID != "tenant-a" {
		t.Fatalf("persisted named databases=%#v", dbs)
	}
}

func TestNamedDatabaseIdentityToolkitOwnerRulesStayDefaultOnly(t *testing.T) {
	client, st, cleanup := startFirestore(t)
	defer cleanup()
	ctxRoot := authCtx("test-root-token")
	const project = "noctaxris-gcp-local"
	namedDoc := "projects/" + project + "/databases/tenant-a/documents/users/uid-own"
	defaultDoc := "projects/" + project + "/databases/(default)/documents/users/uid-own"
	for _, tc := range []struct {
		parent string
		name   string
	}{
		{"projects/" + project + "/databases/tenant-a/documents", namedDoc},
		{"projects/" + project + "/databases/(default)/documents", defaultDoc},
	} {
		if _, err := client.CreateDocument(ctxRoot, &firestorepb.CreateDocumentRequest{
			Parent:       tc.parent,
			CollectionId: "users",
			DocumentId:   "uid-own",
			Document: &firestorepb.Document{Fields: map[string]*firestorepb.Value{
				"role": {ValueType: &firestorepb.Value_StringValue{StringValue: "user"}},
			}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	ownerCtx := authCtx(toolkitJWT("uid-own"))
	if _, err := client.GetDocument(ownerCtx, &firestorepb.GetDocumentRequest{Name: namedDoc}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("toolkit named database read want PermissionDenied got %v", err)
	}
	if _, err := client.CreateDocument(ownerCtx, &firestorepb.CreateDocumentRequest{
		Parent:       "projects/" + project + "/databases/tenant-a/documents",
		CollectionId: "users",
		DocumentId:   "uid-own2",
		Document:     &firestorepb.Document{Fields: map[string]*firestorepb.Value{}},
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("toolkit named database write want PermissionDenied got %v", err)
	}
	if _, err := client.GetDocument(ownerCtx, &firestorepb.GetDocumentRequest{Name: defaultDoc}); err != nil {
		t.Fatalf("toolkit default owner read: %v", err)
	}

	mux := mountRESTForPrincipal(t, st, authn.Principal{Email: "user:uid-own", IsRoot: false})
	rec := doREST(t, mux, http.MethodGet,
		"/v1/projects/"+project+"/databases/tenant-a/documents/users/uid-own", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("toolkit REST named read status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doREST(t, mux, http.MethodGet,
		"/v1/projects/"+project+"/databases/(default)/documents/users/uid-own", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("toolkit REST default owner read status=%d body=%s", rec.Code, rec.Body.String())
	}
}
