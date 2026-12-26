package store_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

func TestCloudBuildWorkspaceHelpers(t *testing.T) {
	dir := t.TempDir()
	key, err := store.LoadOrCreateMasterKey(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	dataRoot := filepath.Join(dir, "data")
	st, err := store.Open(dataRoot, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	workspace, err := st.ResetCbWorkspace("build-1")
	if err != nil {
		t.Fatal(err)
	}
	if rel, err := filepath.Rel(dataRoot, workspace); err != nil || rel == ".." || filepath.IsAbs(rel) {
		t.Fatalf("workspace=%q rel=%q err=%v", workspace, rel, err)
	}
	marker := filepath.Join(workspace, "marker.txt")
	if err := os.WriteFile(marker, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	workspace, err = st.ResetCbWorkspace("build-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("reset should clear previous workspace: err=%v", err)
	}
	if err := st.RemoveCbWorkspace("build-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(workspace); !os.IsNotExist(err) {
		t.Fatalf("remove should delete workspace: err=%v", err)
	}
	if _, err := st.CbWorkspaceDir("../escape"); err == nil {
		t.Fatal("expected traversal build id rejection")
	}
	if _, err := st.CbWorkspaceDir(""); err == nil {
		t.Fatal("expected empty build id rejection")
	}
	if got := store.CbLogObjectName("build-1"); got != "log-build-1.txt" {
		t.Fatalf("log object name=%q", got)
	}
}
