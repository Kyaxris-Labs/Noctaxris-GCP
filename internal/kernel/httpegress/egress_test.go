package httpegress_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/httpegress"
)

func TestValidateLabCatcherAndLocal(t *testing.T) {
	t.Parallel()
	ok := []string{
		"http://127.0.0.1:4588" + httpegress.LabHTTPCatcherPath,
		"http://127.0.0.1:4588" + httpegress.LabHTTPCatcherPath + "/x",
		"http://203.0.113.10:18080/_lab/http-catcher/dynamic",
		"https://example.test:443/_lab/http-catcher/dynamic",
		"http://127.0.0.1:4588" + httpegress.LabDeliveriesPath,
		"http://203.0.113.10:18080" + httpegress.LabDeliveriesPath + "/dynamic",
		"https://example.test:443/deliveries/dynamic",
		"http://localhost:4588/v2/projects/p/locations/us/services/s:invoke",
		"http://[::1]:4588/_noctaxris-gcp/health",
		"http://127.0.0.1:59999/_noctaxris-gcp/oidc-lab/.well-known/jwks.json",
	}
	for _, ep := range ok {
		if err := httpegress.Validate(ep); err != nil {
			t.Fatalf("%s: %v", ep, err)
		}
	}
}

func TestIsLabCatcherRecognizesDeliveriesAlias(t *testing.T) {
	t.Parallel()
	ok := []string{
		"http://203.0.113.10:18080/deliveries",
		"https://example.test:443/deliveries/hook",
		"http://127.0.0.1:4588/deliveries/sub/path",
	}
	for _, raw := range ok {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if !httpegress.IsLabCatcher(u, u.Scheme) {
			t.Fatalf("%s should be recognized as lab catcher", raw)
		}
	}
	for _, raw := range []string{
		"http://203.0.113.10:18080/deliveries-other",
		"ftp://example.test/deliveries",
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if httpegress.IsLabCatcher(u, u.Scheme) {
			t.Fatalf("%s should not be recognized as lab catcher", raw)
		}
	}
}

func TestValidateRejectsPrivateWithoutEgress(t *testing.T) {
	t.Setenv(httpegress.EnvHTTPEgress, "")
	t.Setenv(httpegress.EnvHTTPAllowlist, "")
	for _, ep := range []string{
		"http://127.0.0.1:9/hook",
		"http://10.0.0.5/hook",
		"http://169.254.169.254/latest",
		"http://metadata.google.internal/computeMetadata/v1/",
	} {
		if err := httpegress.Validate(ep); err == nil {
			t.Fatalf("expected reject for %s", ep)
		}
	}
}

func TestValidateAllowlistStillRejectsPrivate(t *testing.T) {
	t.Setenv(httpegress.EnvHTTPEgress, "1")
	t.Setenv(httpegress.EnvHTTPAllowlist, "http://10.0.0.5/hook,http://127.0.0.1:9/x,http://169.254.169.254/latest")
	for _, ep := range []string{
		"http://10.0.0.5/hook",
		"http://127.0.0.1:9/x",
		"http://169.254.169.254/latest",
	} {
		if err := httpegress.Validate(ep); err == nil {
			t.Fatalf("allowlist must not short-circuit private for %s", ep)
		}
	}
}

func TestValidateAllowlistPublicHostname(t *testing.T) {
	publicHook := "https://example.com/noctaxris-gcp-hook"
	t.Setenv(httpegress.EnvHTTPEgress, "")
	t.Setenv(httpegress.EnvHTTPAllowlist, publicHook)
	if err := httpegress.Validate(publicHook); err == nil {
		t.Fatal("allowlist without egress must fail")
	}
	t.Setenv(httpegress.EnvHTTPEgress, "1")
	if err := httpegress.Validate(publicHook); err != nil {
		t.Fatal(err)
	}
	if err := httpegress.Validate("https://example.com/other"); err == nil {
		t.Fatal("exact allowlist mismatch must fail")
	}
}

func TestValidateHostDockerInternalLabPort(t *testing.T) {
	t.Parallel()
	ok := []string{
		"http://host.docker.internal:4588/v1/projects/-/serviceAccounts/sa:generateAccessToken",
		"https://host.docker.internal:4588/storage/v1/b/scratch/o/out",
		"http://HOST.DOCKER.INTERNAL:4588/iamcredentials.googleapis.com/v1/x",
	}
	for _, ep := range ok {
		if err := httpegress.Validate(ep); err != nil {
			t.Fatalf("%s: %v", ep, err)
		}
	}
	for _, ep := range []string{
		"http://host.docker.internal:9/x",
		"http://host.docker.internal/v1/x",
		"https://host.docker.internal/v1/x",
		"http://host.docker.internal:8443/v1/x",
	} {
		if err := httpegress.Validate(ep); err == nil {
			t.Fatalf("expected reject for %s", ep)
		}
	}
}

func TestClientRejectsRedirects(t *testing.T) {
	t.Parallel()
	client := httpegress.Client(0)
	if client.CheckRedirect == nil {
		t.Fatal("CheckRedirect must be set")
	}
	err := client.CheckRedirect(nil, nil)
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("expected redirect denial, got %v", err)
	}
}
