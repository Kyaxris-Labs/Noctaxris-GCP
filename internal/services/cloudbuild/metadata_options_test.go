package cloudbuild

import (
	"path/filepath"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

func TestBuildMetadataIdentityRequiresExplicitSAAndPermission(t *testing.T) {
	dir := t.TempDir()
	key, err := store.LoadOrCreateMasterKey(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "data"), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	const project = "noctaxris-gcp-local"
	const buildSA = "builder@" + project + ".iam.gserviceaccount.com"
	if err := st.EnsureRoot(project, "root@"+project+".iam.gserviceaccount.com"); err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureServiceAccount(project, buildSA, "Builder"); err != nil {
		t.Fatal(err)
	}
	runner := &EngineRunner{Store: st, Authz: &authz.Evaluator{Policies: st, Roles: st}}
	explicit := store.CbBuild{
		ProjectID: project,
		BuildJSON: `{"serviceAccount":"` + buildSA + `","steps":[{"name":"alpine:3.23"}]}`,
	}
	opts, err := runner.buildMetadataOptions(explicit, buildSA)
	if err != nil {
		t.Fatal(err)
	}
	if opts.IdentityAllowed {
		t.Fatal("identity must be denied without iam.serviceAccounts.getOpenIdToken")
	}
	if opts.ProjectID != project || opts.ProjectNumber != store.LabProjectNumber(project) || opts.ServiceAccountUniqueID == "" {
		t.Fatalf("metadata options=%#v", opts)
	}
	if err := st.PutIAMPolicyJSON("projects/"+project, authz.Policy{
		Bindings: []authz.Binding{{
			Role:    "roles/iam.serviceAccountOpenIdTokenCreator",
			Members: []string{"serviceAccount:" + buildSA},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	opts, err = runner.buildMetadataOptions(explicit, buildSA)
	if err != nil {
		t.Fatal(err)
	}
	if !opts.IdentityAllowed {
		t.Fatal("explicit build SA with getOpenIdToken should allow metadata identity")
	}
	defaultSA := store.CbBuild{
		ProjectID: project,
		BuildJSON: `{"steps":[{"name":"alpine:3.23"}]}`,
	}
	opts, err = runner.buildMetadataOptions(defaultSA, buildSA)
	if err != nil {
		t.Fatal(err)
	}
	if opts.IdentityAllowed {
		t.Fatal("Cloud Build ID token generation is unsupported for the default service account")
	}
}
