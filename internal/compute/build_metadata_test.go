package compute

import (
	"context"
	"strings"
	"testing"
)

func TestBuildMetadataServerConfig(t *testing.T) {
	t.Parallel()
	cfg := buildMetadataContainerConfig("builder@example.iam.gserviceaccount.com", "ngsa_token", 3600)
	if cfg.Image != BuildMetadataImage {
		t.Fatalf("image=%q", cfg.Image)
	}
	if len(cfg.Entrypoint) != 1 || cfg.Entrypoint[0] != "python3" {
		t.Fatalf("entrypoint=%#v", cfg.Entrypoint)
	}
	if len(cfg.Cmd) < 3 || cfg.Cmd[0] != "-u" || cfg.Cmd[1] != "-c" {
		t.Fatalf("cmd=%#v", cfg.Cmd)
	}
	script := cfg.Cmd[2]
	for _, want := range []string{
		"Metadata-Flavor",
		"/computeMetadata/v1",
		"instance/service-accounts/default/token",
		"instance/service-accounts/default/email",
		"instance/service-accounts/default/identity",
		"project/project-id",
		"project/numeric-project-id",
		"X-Forwarded-For",
		"NOCTAXRIS_GCP_METADATA_IDENTITY_ALLOWED",
		"metadata-ready",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("metadata script lacks %q", want)
		}
	}
	env := map[string]string{}
	for _, item := range cfg.Env {
		if key, val, ok := strings.Cut(item, "="); ok {
			env[key] = val
		}
	}
	if env["NOCTAXRIS_GCP_METADATA_EMAIL"] != "builder@example.iam.gserviceaccount.com" {
		t.Fatalf("email env=%#v", env)
	}
	if env["NOCTAXRIS_GCP_METADATA_TOKEN"] != "ngsa_token" {
		t.Fatalf("token env=%#v", env)
	}
	if env["NOCTAXRIS_GCP_METADATA_EXPIRES_IN"] != "3600" {
		t.Fatalf("expires env=%#v", env)
	}
	if env["NOCTAXRIS_GCP_METADATA_IDENTITY_ALLOWED"] != "0" {
		t.Fatalf("default identity allowed env=%#v", env)
	}
	if env["NOCTAXRIS_GCP_METADATA_SIGN_N"] == "" || env["NOCTAXRIS_GCP_METADATA_SIGN_D"] == "" {
		t.Fatalf("missing metadata signer env=%#v", env)
	}
}

func TestBuildMetadataOptionsEnv(t *testing.T) {
	t.Parallel()
	cfg := buildMetadataContainerConfig("builder@example.iam.gserviceaccount.com", "ngsa_token", 3600, BuildMetadataOptions{
		ProjectID:              "noctaxris-gcp-local",
		ProjectNumber:          "100000000001",
		ServiceAccountUniqueID: "107517467455664443765",
		IdentityAllowed:        true,
	})
	env := map[string]string{}
	for _, item := range cfg.Env {
		if key, val, ok := strings.Cut(item, "="); ok {
			env[key] = val
		}
	}
	for key, want := range map[string]string{
		"NOCTAXRIS_GCP_METADATA_PROJECT_ID":       "noctaxris-gcp-local",
		"NOCTAXRIS_GCP_METADATA_PROJECT_NUMBER":   "100000000001",
		"NOCTAXRIS_GCP_METADATA_UNIQUE_ID":        "107517467455664443765",
		"NOCTAXRIS_GCP_METADATA_IDENTITY_ALLOWED": "1",
	} {
		if env[key] != want {
			t.Fatalf("%s=%q want %q", key, env[key], want)
		}
	}
}

func TestBuildMetadataNetworkConfig(t *testing.T) {
	t.Parallel()
	networkName := "noctaxris-gcp-cb-test"
	host := buildMetadataHostConfig(networkName)
	if string(host.NetworkMode) != networkName {
		t.Fatalf("network mode=%q", host.NetworkMode)
	}
	if host.Sysctls["net.ipv6.conf.all.disable_ipv6"] != "1" ||
		host.Sysctls["net.ipv6.conf.default.disable_ipv6"] != "1" {
		t.Fatalf("sysctls=%#v", host.Sysctls)
	}
	netcfg := buildMetadataNetworkingConfig(networkName)
	endpoint := netcfg.EndpointsConfig[networkName]
	if endpoint == nil {
		t.Fatalf("missing endpoint config: %#v", netcfg.EndpointsConfig)
	}
	got := strings.Join(endpoint.Aliases, ",")
	if got != "metadata.google.internal,metadata" {
		t.Fatalf("aliases=%q", got)
	}
	// Mutating the returned config must not alter the package-level alias list.
	endpoint.Aliases[0] = "changed"
	if BuildMetadataAliases[0] != "metadata.google.internal" {
		t.Fatalf("aliases mutated: %#v", BuildMetadataAliases)
	}
}

func TestStartBuildMetadataDisabled(t *testing.T) {
	c, err := Dial("", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.StartBuildMetadata(context.Background(), "a@example.com", "tok", 3600); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("disabled start: %v", err)
	}
	if err := c.RemoveBuildMetadata(context.Background(), BuildMetadataShim{}); err != nil {
		t.Fatalf("disabled remove should be a no-op: %v", err)
	}
}
