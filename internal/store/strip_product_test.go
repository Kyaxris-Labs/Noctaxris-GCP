package store_test

import (
	"path/filepath"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

func TestStripProductOrganizationDefaults(t *testing.T) {
	t.Setenv(config.EnvStripProduct, "1")
	st := openAppEngineCRMStore(t)

	org, ok, err := st.GetOrganization(store.LabOrganizationID)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || org.Name != store.LabOrganizationName || org.DisplayName != store.LabOrganizationDisplayName {
		t.Fatalf("org = %#v ok=%v", org, ok)
	}
	if _, ok, err := st.GetOrganization(store.DefaultOrganizationID); err != nil || ok {
		t.Fatalf("branded org present under strip: ok=%v err=%v", ok, err)
	}
	proj, ok, err := st.GetProject("noctaxris-gcp-local")
	if err != nil || !ok {
		t.Fatalf("project ok=%v err=%v", ok, err)
	}
	if proj.Parent != store.LabOrganizationName {
		t.Fatalf("project parent = %q want %q", proj.Parent, store.LabOrganizationName)
	}
}

func TestStripProductCreateProjectParent(t *testing.T) {
	t.Setenv(config.EnvStripProduct, "true")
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

	p, created, err := st.CreateProject(store.Project{ID: "strip-parent-proj"})
	if err != nil || !created {
		t.Fatalf("create project created=%v err=%v", created, err)
	}
	if p.Parent != store.LabOrganizationName {
		t.Fatalf("parent = %q want %q", p.Parent, store.LabOrganizationName)
	}
}
