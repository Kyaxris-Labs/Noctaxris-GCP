package authn_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
)

func TestScopeAllowsCanonicalServiceScopes(t *testing.T) {
	const (
		storageRead   = "https://www.googleapis.com/auth/devstorage.read_only"
		storageWrite  = "https://www.googleapis.com/auth/devstorage.write_only"
		storageRW     = "https://www.googleapis.com/auth/devstorage.read_write"
		storageFull   = "https://www.googleapis.com/auth/storage.full_control"
		pubsub        = "https://www.googleapis.com/auth/pubsub"
		computeRead   = "https://www.googleapis.com/auth/compute.readonly"
		loggingRead   = "https://www.googleapis.com/auth/logging.read"
		loggingWrite  = "https://www.googleapis.com/auth/logging.write"
		monitorRead   = "https://www.googleapis.com/auth/monitoring.read"
		monitorWrite  = "https://www.googleapis.com/auth/monitoring.write"
		platformRead  = "https://www.googleapis.com/auth/cloud-platform.read-only"
		platform      = "https://www.googleapis.com/auth/cloud-platform"
		unknownScope  = "https://www.googleapis.com/auth/unmapped-api"
		serviceScoped = "https://www.googleapis.com/auth/iamcredentials"
	)

	if !authn.ScopeAllows(nil, authn.ServiceStorage, authn.AccessWrite) {
		t.Fatal("unscoped token must allow full access")
	}

	readOnly := []string{storageRead}
	if !authn.ScopeAllows(readOnly, authn.ServiceStorage, authn.AccessRead) {
		t.Fatal("storage read-only should allow reads")
	}
	if authn.ScopeAllows(readOnly, authn.ServiceStorage, authn.AccessWrite) {
		t.Fatal("storage read-only must deny writes")
	}
	if authn.ScopeAllows(readOnly, authn.ServicePubSub, authn.AccessRead) {
		t.Fatal("storage scope must not grant pubsub")
	}

	writeOnly := []string{storageWrite}
	if authn.ScopeAllows(writeOnly, authn.ServiceStorage, authn.AccessRead) {
		t.Fatal("storage write-only must deny reads")
	}
	if !authn.ScopeAllows(writeOnly, authn.ServiceStorage, authn.AccessWrite) {
		t.Fatal("storage write-only should allow writes")
	}

	for _, scope := range []string{storageRW, storageFull, "https://www.googleapis.com/auth/storage.read_write"} {
		if !authn.ScopeAllows([]string{scope}, authn.ServiceStorage, authn.AccessRead) ||
			!authn.ScopeAllows([]string{scope}, authn.ServiceStorage, authn.AccessWrite) {
			t.Fatalf("%s should allow storage reads and writes", scope)
		}
		if authn.ScopeAllows([]string{scope}, authn.ServicePubSub, authn.AccessRead) {
			t.Fatalf("%s must not grant unrelated service", scope)
		}
	}

	if !authn.ScopeAllows([]string{pubsub}, authn.ServicePubSub, authn.AccessWrite) ||
		authn.ScopeAllows([]string{pubsub}, authn.ServiceStorage, authn.AccessRead) {
		t.Fatal("pubsub scope must be service-specific")
	}
	if !authn.ScopeAllows([]string{computeRead}, authn.ServiceCompute, authn.AccessRead) ||
		authn.ScopeAllows([]string{computeRead}, authn.ServiceCompute, authn.AccessWrite) {
		t.Fatal("compute readonly scope semantics")
	}
	if !authn.ScopeAllows([]string{loggingRead}, authn.ServiceLogging, authn.AccessRead) ||
		authn.ScopeAllows([]string{loggingRead}, authn.ServiceLogging, authn.AccessWrite) {
		t.Fatal("logging.read semantics")
	}
	if authn.ScopeAllows([]string{loggingWrite}, authn.ServiceLogging, authn.AccessRead) ||
		!authn.ScopeAllows([]string{loggingWrite}, authn.ServiceLogging, authn.AccessWrite) {
		t.Fatal("logging.write semantics")
	}
	if !authn.ScopeAllows([]string{monitorRead}, authn.ServiceMonitoring, authn.AccessRead) ||
		authn.ScopeAllows([]string{monitorRead}, authn.ServiceMonitoring, authn.AccessWrite) {
		t.Fatal("monitoring.read semantics")
	}
	if authn.ScopeAllows([]string{monitorWrite}, authn.ServiceMonitoring, authn.AccessRead) ||
		!authn.ScopeAllows([]string{monitorWrite}, authn.ServiceMonitoring, authn.AccessWrite) {
		t.Fatal("monitoring.write semantics")
	}
	if !authn.ScopeAllows([]string{platformRead}, authn.ServiceStorage, authn.AccessRead) ||
		authn.ScopeAllows([]string{platformRead}, authn.ServiceStorage, authn.AccessWrite) {
		t.Fatal("cloud-platform.read-only semantics")
	}
	if !authn.ScopeAllows([]string{platform}, authn.ServiceCompute, authn.AccessWrite) {
		t.Fatal("cloud-platform should allow all services")
	}
	if !authn.ScopeGrantsAllAPIs([]string{platform}) || authn.ScopeGrantsAllAPIs([]string{platformRead}) {
		t.Fatal("global full vs read-only detection")
	}
	if !authn.ScopeAllows([]string{serviceScoped}, authn.ServiceIAMCredentials, authn.AccessWrite) ||
		authn.ScopeAllows([]string{serviceScoped}, authn.ServiceIAM, authn.AccessRead) {
		t.Fatal("iamcredentials scope must be limited to credentials service")
	}

	for _, bad := range []string{unknownScope, "openid", "not-a-scope", "https://www.googleapis.com/auth/"} {
		if authn.ScopeAllows([]string{bad}, authn.ServiceStorage, authn.AccessRead) ||
			authn.ScopeAllows([]string{bad}, authn.ServiceStorage, authn.AccessWrite) {
			t.Fatalf("scope %q must fail closed", bad)
		}
	}
}

func TestValidateOAuthScopeSyntax(t *testing.T) {
	for _, good := range []string{
		"openid", "email", "profile",
		"https://www.googleapis.com/auth/cloud-platform",
		"https://www.googleapis.com/auth/devstorage.read_only",
		"https://www.googleapis.com/auth/unmapped-but-syntactically-valid",
	} {
		if err := authn.ValidateOAuthScopeSyntax(good); err != nil {
			t.Fatalf("%q should be valid: %v", good, err)
		}
	}
	for _, bad := range []string{
		"", "   ", "not-a-scope", "https://www.googleapis.com/auth/",
		"https://www.googleapis.com/auth/bad scope", "https://evil.example/auth/pubsub",
	} {
		if err := authn.ValidateOAuthScopeSyntax(bad); err == nil {
			t.Fatalf("%q should be rejected", bad)
		}
	}
	if err := authn.ValidateOAuthScopes(nil); err == nil {
		t.Fatal("empty scope list should be rejected")
	}
	if err := authn.ValidateOAuthScopes([]string{
		"https://www.googleapis.com/auth/cloud-platform",
		"https://www.googleapis.com/auth/pubsub",
	}); err != nil {
		t.Fatal(err)
	}
}

type scopedTokens struct {
	email  string
	scopes []string
	found  bool
}

func (m scopedTokens) LookupAccessToken(tokenHash string, now time.Time) (string, bool, error) {
	_ = tokenHash
	_ = now
	return m.email, true, nil
}

func (m scopedTokens) LookupAccessTokenScopes(tokenHash string) ([]string, bool, error) {
	_ = tokenHash
	return m.scopes, m.found, nil
}

func TestAuthenticateTokenAttachesExplicitScopes(t *testing.T) {
	const scope = "https://www.googleapis.com/auth/devstorage.read_only"
	a := &authn.Authenticator{
		Tokens: scopedTokens{
			email:  "sa@noctaxris-gcp-local.iam.gserviceaccount.com",
			scopes: []string{scope},
			found:  true,
		},
	}
	p, err := a.AuthenticateToken("scoped-token")
	if err != nil {
		t.Fatal(err)
	}
	if p.IsRoot || !p.HasExplicitScopes() || len(p.Scopes) != 1 || p.Scopes[0] != scope {
		t.Fatalf("principal = %+v", p)
	}

	req := httptest.NewRequest(http.MethodGet, "/storage/v1/b?access_token=scoped-token", nil)
	req.Header.Set("Authorization", "bEaReR scoped-token")
	p, err = a.AuthenticateRequest(req)
	if err != nil || len(p.Scopes) != 1 || p.Scopes[0] != scope {
		t.Fatalf("case-insensitive bearer scopes: p=%+v err=%v", p, err)
	}

	req = httptest.NewRequest(http.MethodGet, "/storage/v1/b?access_token=scoped-token", nil)
	p, err = a.AuthenticateRequest(req)
	if err != nil || len(p.Scopes) != 1 || p.Scopes[0] != scope {
		t.Fatalf("query token scopes: p=%+v err=%v", p, err)
	}

	unscoped := &authn.Authenticator{
		Tokens: scopedTokens{email: "sa2@example.com", found: false},
	}
	p, err = unscoped.AuthenticateToken("legacy-token")
	if err != nil {
		t.Fatal(err)
	}
	if p.HasExplicitScopes() || !authn.ScopeAllows(p.Scopes, authn.ServiceStorage, authn.AccessWrite) {
		t.Fatalf("unscoped principal must retain full access: %+v", p)
	}

	root := &authn.Authenticator{RootAccessToken: "root-secret", RootServiceAccount: "root@example.com"}
	p, err = root.AuthenticateRequest(httptest.NewRequest(http.MethodGet, "/v1/projects", nil))
	if err == nil || p.IsRoot {
		t.Fatalf("missing root header should fail: p=%+v err=%v", p, err)
	}
	rootReq := httptest.NewRequest(http.MethodGet, "/v1/projects", nil)
	rootReq.Header.Set("Authorization", "Bear"+"er root-secret")
	p, err = root.AuthenticateRequest(rootReq)
	if err != nil || !p.IsRoot || p.HasExplicitScopes() {
		t.Fatalf("root principal = %+v err=%v", p, err)
	}
}
