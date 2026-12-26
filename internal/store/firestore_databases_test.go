package store_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

func TestFirestoreNamedDatabaseWildcardEscaping(t *testing.T) {
	st := openTestStore(t)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, d := range []store.FirestoreDoc{
		{
			Path: "projects/p1/databases/named_db/documents/user_notes/n1", ProjectID: "p1",
			CollectionID: "user_notes", DocumentID: "n1", FieldsJSON: `{}`,
			CreateTime: now, UpdateTime: now,
		},
		{
			Path: "projects/p1/databases/namedXdb/documents/user_notes/n2", ProjectID: "p1",
			CollectionID: "user_notes", DocumentID: "n2", FieldsJSON: `{}`,
			CreateTime: now, UpdateTime: now,
		},
	} {
		if err := st.PutFirestoreDoc(d); err != nil {
			t.Fatal(err)
		}
	}
	docs, err := st.ListFirestoreDocs("p1", "projects/p1/databases/named_db/documents", "user_notes", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) != 1 || docs[0].DocumentID != "n1" {
		t.Fatalf("underscore database prefix docs=%#v", docs)
	}
	group, err := st.ListFirestoreDocsByCollectionInDatabase("p1", "named_db", "user_notes", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(group) != 1 || group[0].DocumentID != "n1" {
		t.Fatalf("underscore collection group=%#v", group)
	}
}

func TestFirestoreDatabaseMetadataAndDocPartitioningAcrossReopen(t *testing.T) {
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

	created, err := st.EnsureFirestoreDatabase("p1", "named-db")
	if err != nil {
		t.Fatal(err)
	}
	if created.Name != "projects/p1/databases/named-db" || created.DatabaseID != "named-db" || created.CreateTime == "" {
		t.Fatalf("ensured database=%#v", created)
	}
	again, err := st.EnsureFirestoreDatabase("p1", "named-db")
	if err != nil {
		t.Fatal(err)
	}
	if again.CreateTime != created.CreateTime {
		t.Fatalf("ensure must preserve metadata: %#v vs %#v", created, again)
	}
	existing, wasCreated, err := st.CreateFirestoreDatabase("p1", "named-db", "eur3")
	if err != nil || wasCreated || existing.LocationID != "nam5" {
		t.Fatalf("duplicate create existing=%#v created=%v err=%v", existing, wasCreated, err)
	}
	extra, wasCreated, err := st.CreateFirestoreDatabase("p1", "new-db", "eur3")
	if err != nil || !wasCreated || extra.LocationID != "eur3" {
		t.Fatalf("create new-db=%#v created=%v err=%v", extra, wasCreated, err)
	}
	listed, err := st.ListFirestoreDatabases("p1")
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 2 || listed[0].DatabaseID != "named-db" || listed[1].DatabaseID != "new-db" {
		t.Fatalf("listed databases=%#v", listed)
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	docs := []store.FirestoreDoc{
		{
			Path: "projects/p1/databases/(default)/documents/items/d1", ProjectID: "p1",
			CollectionID: "items", DocumentID: "d1", FieldsJSON: `{"v":{"stringValue":"default"}}`,
			CreateTime: now, UpdateTime: now,
		},
		{
			Path: "projects/p1/databases/named-db/documents/items/d1", ProjectID: "p1",
			CollectionID: "items", DocumentID: "d1", FieldsJSON: `{"v":{"stringValue":"named"}}`,
			CreateTime: now, UpdateTime: now,
		},
		{
			Path: "projects/p1/databases/named-db/documents/rooms/r1/items/d2", ProjectID: "p1",
			CollectionID: "items", DocumentID: "d2", FieldsJSON: `{"v":{"stringValue":"nested"}}`,
			CreateTime: now, UpdateTime: now,
		},
		{
			Path: "projects/p1/databases/named-db/documents/notes/n1", ProjectID: "p1",
			CollectionID: "notes", DocumentID: "n1", FieldsJSON: `{}`,
			CreateTime: now, UpdateTime: now,
		},
	}
	for _, d := range docs {
		if err := st.PutFirestoreDoc(d); err != nil {
			t.Fatal(err)
		}
	}
	defaultDocs, err := st.ListFirestoreDocs("p1", "projects/p1/databases/(default)/documents", "items", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(defaultDocs) != 1 || defaultDocs[0].Path != docs[0].Path {
		t.Fatalf("default docs=%#v", defaultDocs)
	}
	namedDocs, err := st.ListFirestoreDocs("p1", "projects/p1/databases/named-db/documents", "items", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(namedDocs) != 1 || namedDocs[0].Path != docs[1].Path {
		t.Fatalf("named docs=%#v", namedDocs)
	}
	group, err := st.ListFirestoreDocsByCollectionInDatabase("p1", "named-db", "items", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(group) != 2 || group[0].Path != docs[1].Path || group[1].Path != docs[2].Path {
		t.Fatalf("named collection group=%#v", group)
	}
	ids, err := st.ListFirestoreCollectionIDsInDatabase("p1", "named-db")
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 || ids[0] != "items" || ids[1] != "notes" {
		t.Fatalf("named collection ids=%v", ids)
	}
	defaultIDs, err := st.ListFirestoreCollectionIDsInDatabase("p1", "(default)")
	if err != nil {
		t.Fatal(err)
	}
	if len(defaultIDs) != 1 || defaultIDs[0] != "items" {
		t.Fatalf("default collection ids=%v", defaultIDs)
	}

	if err := st.PutFirestoreTransaction("tok-named", "projects/p1/databases/named-db", "p1"); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.DeleteFirestoreTransactionForDatabase("tok-named", "projects/p1/databases/(default)"); err != nil || ok {
		t.Fatalf("mismatched transaction delete ok=%v err=%v", ok, err)
	}
	if ok, err := st.DeleteFirestoreTransactionForDatabase("tok-named", "projects/p1/databases/named-db"); err != nil || !ok {
		t.Fatalf("matching transaction delete ok=%v err=%v", ok, err)
	}

	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(root, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	got, ok, err := reopened.GetFirestoreDatabase("p1", "named-db")
	if err != nil || !ok {
		t.Fatalf("reopened get ok=%v err=%v", ok, err)
	}
	if got.Name != created.Name || got.LocationID != "nam5" || got.CreateTime != created.CreateTime {
		t.Fatalf("reopened database=%#v want=%#v", got, created)
	}
	listed, err = reopened.ListFirestoreDatabases("p1")
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 2 || listed[1].LocationID != "eur3" {
		t.Fatalf("reopened listed=%#v", listed)
	}
	group, err = reopened.ListFirestoreDocsByCollectionInDatabase("p1", "named-db", "items", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(group) != 2 {
		t.Fatalf("reopened named group=%#v", group)
	}
	doc, ok, err := reopened.GetFirestoreDoc(docs[1].Path)
	if err != nil || !ok || doc.FieldsJSON != docs[1].FieldsJSON {
		t.Fatalf("reopened doc=%#v ok=%v err=%v", doc, ok, err)
	}
}
