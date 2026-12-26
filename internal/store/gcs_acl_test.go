package store_test

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

func openGCSACLStoreAt(t *testing.T, dir string, key store.MasterKey) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(dir, "data"), key)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestGCSACLDefaultsMutationsAndReopen(t *testing.T) {
	dir := t.TempDir()
	key, err := store.LoadOrCreateMasterKey(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	st := openGCSACLStoreAt(t, dir, key)
	project := "noctaxris-gcp-local"
	if err := st.EnsureRoot(project, "root@"+project+".iam.gserviceaccount.com"); err != nil {
		t.Fatal(err)
	}
	if _, created, err := st.CreateBucket("acl-store-b", project, "US", "STANDARD"); err != nil || !created {
		t.Fatalf("create bucket created=%v err=%v", created, err)
	}
	if _, err := st.PutObjectBytes("acl-store-b", "dir/obj.txt", "text/plain", []byte("payload")); err != nil {
		t.Fatal(err)
	}

	number := store.LabProjectNumber(project)
	defaults := map[string]string{
		"project-owners-" + number:  "OWNER",
		"project-editors-" + number: "OWNER",
		"project-viewers-" + number: "READER",
	}

	assertDefaults := func(t *testing.T, entries []store.GCSACLEntry) {
		t.Helper()
		if len(entries) != len(defaults) {
			t.Fatalf("entries = %#v", entries)
		}
		for i, entry := range entries {
			want, ok := defaults[entry.Entity]
			if !ok || entry.Role != want {
				t.Fatalf("default entry %d = %#v, want role %q", i, entry, want)
			}
			if i > 0 && entries[i-1].Entity >= entry.Entity {
				t.Fatalf("entries not sorted deterministically: %#v", entries)
			}
		}
	}

	bucketEntries, err := st.ListBucketACLEntries("acl-store-b")
	if err != nil {
		t.Fatal(err)
	}
	assertDefaults(t, bucketEntries)

	objectEntries, err := st.ListObjectACLEntries("acl-store-b", "dir/obj.txt")
	if err != nil {
		t.Fatal(err)
	}
	assertDefaults(t, objectEntries)

	if role, found, err := st.GetBucketACLEntry("acl-store-b", "project-viewers-"+number); err != nil || !found || role != "READER" {
		t.Fatalf("get default = %q found=%v err=%v", role, found, err)
	}
	if err := st.InsertBucketACLEntry("acl-store-b", "user-a@example.com", "WRITER"); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertBucketACLEntry("acl-store-b", "user-a@example.com", "READER"); !errors.Is(err, store.ErrGCSACLEntryExists) {
		t.Fatalf("duplicate insert err = %v", err)
	}
	if ok, err := st.SetBucketACLEntry("acl-store-b", "user-a@example.com", "READER"); err != nil || !ok {
		t.Fatalf("set bucket acl ok=%v err=%v", ok, err)
	}
	if ok, err := st.SetBucketACLEntry("acl-store-b", "missing@example.com", "READER"); err != nil || ok {
		t.Fatalf("set missing bucket acl ok=%v err=%v", ok, err)
	}
	deleted, err := st.DeleteBucketACLEntry("acl-store-b", "project-viewers-"+number)
	if err != nil || !deleted {
		t.Fatalf("delete default bucket acl deleted=%v err=%v", deleted, err)
	}
	if deleted, err := st.DeleteBucketACLEntry("acl-store-b", "missing@example.com"); err != nil || deleted {
		t.Fatalf("delete missing bucket acl deleted=%v err=%v", deleted, err)
	}

	if err := st.InsertObjectACLEntry("acl-store-b", "dir/obj.txt", "user-b@example.com", "READER"); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.SetObjectACLEntry("acl-store-b", "dir/obj.txt", "user-b@example.com", "OWNER"); err != nil || !ok {
		t.Fatalf("set object acl ok=%v err=%v", ok, err)
	}
	if ok, err := st.SetObjectACLEntry("acl-store-b", "dir/obj.txt", "missing@example.com", "OWNER"); err != nil || ok {
		t.Fatalf("set missing object acl ok=%v err=%v", ok, err)
	}
	if err := st.InsertObjectACLEntry("acl-store-b", "dir/obj.txt", "user-b@example.com", "READER"); !errors.Is(err, store.ErrGCSACLEntryExists) {
		t.Fatalf("duplicate object insert err = %v", err)
	}
	if deleted, err := st.DeleteObjectACLEntry("acl-store-b", "dir/obj.txt", "user-a@example.com"); err != nil || deleted {
		t.Fatalf("delete missing object acl deleted=%v err=%v", deleted, err)
	}

	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = openGCSACLStoreAt(t, dir, key)
	t.Cleanup(func() { _ = st.Close() })

	bucketEntries, err = st.ListBucketACLEntries("acl-store-b")
	if err != nil {
		t.Fatal(err)
	}
	if len(bucketEntries) != 3 {
		t.Fatalf("bucket entries after reopen = %#v", bucketEntries)
	}
	roles := map[string]string{}
	for _, entry := range bucketEntries {
		roles[entry.Entity] = entry.Role
	}
	if roles["user-a@example.com"] != "READER" {
		t.Fatalf("updated bucket entry missing after reopen: %#v", bucketEntries)
	}
	if _, ok := roles["project-viewers-"+number]; ok {
		t.Fatalf("deleted default was re-seeded after reopen: %#v", bucketEntries)
	}
	if roles["project-owners-"+number] != "OWNER" || roles["project-editors-"+number] != "OWNER" {
		t.Fatalf("bucket defaults changed after reopen: %#v", bucketEntries)
	}

	objectEntries, err = st.ListObjectACLEntries("acl-store-b", "dir/obj.txt")
	if err != nil {
		t.Fatal(err)
	}
	objectRoles := map[string]string{}
	for _, entry := range objectEntries {
		objectRoles[entry.Entity] = entry.Role
	}
	if objectRoles["user-b@example.com"] != "OWNER" {
		t.Fatalf("object entry missing after reopen: %#v", objectEntries)
	}
	if len(objectEntries) != 4 {
		t.Fatalf("object entries after reopen = %#v", objectEntries)
	}
}

func TestGCSACLDeleteAllStaysEmpty(t *testing.T) {
	st := openTestStore(t)
	project := "noctaxris-gcp-local"
	if _, created, err := st.CreateBucket("acl-empty-b", project, "US", "STANDARD"); err != nil || !created {
		t.Fatalf("create bucket created=%v err=%v", created, err)
	}
	entries, err := st.ListBucketACLEntries("acl-empty-b")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		ok, err := st.DeleteBucketACLEntry("acl-empty-b", entry.Entity)
		if err != nil || !ok {
			t.Fatalf("delete %s ok=%v err=%v", entry.Entity, ok, err)
		}
	}
	entries, err = st.ListBucketACLEntries("acl-empty-b")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("entries after deleting all = %#v", entries)
	}
}

func TestGCSACLMissingResourcesAndDeleteBucketCleanup(t *testing.T) {
	st := openTestStore(t)
	project := "noctaxris-gcp-local"
	if _, err := st.ListBucketACLEntries("missing-bucket"); !errors.Is(err, store.ErrGCSACLBucketNotFound) {
		t.Fatalf("missing bucket list err = %v", err)
	}
	if _, _, err := st.GetBucketACLEntry("missing-bucket", "user@example.com"); !errors.Is(err, store.ErrGCSACLBucketNotFound) {
		t.Fatalf("missing bucket get err = %v", err)
	}
	if err := st.InsertBucketACLEntry("missing-bucket", "user@example.com", "READER"); !errors.Is(err, store.ErrGCSACLBucketNotFound) {
		t.Fatalf("missing bucket insert err = %v", err)
	}

	if _, created, err := st.CreateBucket("acl-clean-b", project, "US", "STANDARD"); err != nil || !created {
		t.Fatalf("create bucket created=%v err=%v", created, err)
	}
	if _, err := st.ListObjectACLEntries("acl-clean-b", "missing.txt"); !errors.Is(err, store.ErrGCSACLObjectNotFound) {
		t.Fatalf("missing object list err = %v", err)
	}
	if err := st.InsertObjectACLEntry("acl-clean-b", "missing.txt", "user@example.com", "READER"); !errors.Is(err, store.ErrGCSACLObjectNotFound) {
		t.Fatalf("missing object insert err = %v", err)
	}
	if err := st.InsertBucketACLEntry("acl-clean-b", "user@example.com", "READER"); err != nil {
		t.Fatal(err)
	}
	if found, err := st.DeleteBucket("acl-clean-b"); err != nil || !found {
		t.Fatalf("delete bucket found=%v err=%v", found, err)
	}
	if _, created, err := st.CreateBucket("acl-clean-b", project, "US", "STANDARD"); err != nil || !created {
		t.Fatalf("recreate bucket created=%v err=%v", created, err)
	}
	entries, err := st.ListBucketACLEntries("acl-clean-b")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Entity == "user@example.com" {
			t.Fatalf("stale ACL survived bucket delete/recreate: %#v", entries)
		}
	}
	if len(entries) != 3 {
		t.Fatalf("recreated bucket entries = %#v", entries)
	}
}

func TestGCSACLConcurrentInsertAtomic(t *testing.T) {
	st := openTestStore(t)
	project := "noctaxris-gcp-local"
	if _, created, err := st.CreateBucket("acl-conc-b", project, "US", "STANDARD"); err != nil || !created {
		t.Fatalf("create bucket created=%v err=%v", created, err)
	}
	const n = 12
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs <- st.InsertBucketACLEntry("acl-conc-b", fmt.Sprintf("user-%d@example.com", i), "READER")
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent insert: %v", err)
		}
	}
	entries, err := st.ListBucketACLEntries("acl-conc-b")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != n+3 {
		t.Fatalf("entries after concurrent inserts = %d", len(entries))
	}
}
