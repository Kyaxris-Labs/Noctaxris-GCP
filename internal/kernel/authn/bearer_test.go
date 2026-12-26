package authn_test

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/jwtutil"
)

type memTokens struct {
	email string
	ok    bool
}

func (m memTokens) LookupAccessToken(tokenHash string, now time.Time) (string, bool, error) {
	_ = tokenHash
	_ = now
	return m.email, m.ok, nil
}

func TestAuthenticateRootBearer(t *testing.T) {
	a := &authn.Authenticator{
		RootServiceAccount: "root@noctaxris-gcp-local.iam.gserviceaccount.com",
		RootAccessToken:    "root-secret",
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/projects", nil)
	req.Header.Set("Authorization", "Bearer root-secret")
	p, err := a.AuthenticateRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if !p.IsRoot || p.Email != "root@noctaxris-gcp-local.iam.gserviceaccount.com" {
		t.Fatalf("principal = %+v", p)
	}
}

func TestAuthenticateRejectsMissingAndInvalid(t *testing.T) {
	a := &authn.Authenticator{
		RootServiceAccount: "root@noctaxris-gcp-local.iam.gserviceaccount.com",
		RootAccessToken:    "root-secret",
		Tokens:             memTokens{},
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/projects", nil)
	if _, err := a.AuthenticateRequest(req); err != authn.ErrUnauthenticated {
		t.Fatalf("missing auth: err = %v", err)
	}
	req.Header.Set("Authorization", "Bearer wrong")
	if _, err := a.AuthenticateRequest(req); err != authn.ErrInvalidToken {
		t.Fatalf("wrong token: err = %v", err)
	}
	req.Header.Set("Authorization", "Basic abc")
	if _, err := a.AuthenticateRequest(req); err != authn.ErrUnauthenticated {
		t.Fatalf("non-bearer: err = %v", err)
	}
}

func TestAuthenticateRegisteredToken(t *testing.T) {
	a := &authn.Authenticator{
		RootAccessToken: "root-secret",
		Tokens:          memTokens{email: "sa@noctaxris-gcp-local.iam.gserviceaccount.com", ok: true},
	}
	p, err := a.AuthenticateToken("participant-token")
	if err != nil {
		t.Fatal(err)
	}
	if p.IsRoot || p.Email != "sa@noctaxris-gcp-local.iam.gserviceaccount.com" {
		t.Fatalf("principal = %+v", p)
	}
}

func TestAuthenticateLabOIDCBearer(t *testing.T) {
	email := "oidc-sa@noctaxris-gcp-local.iam.gserviceaccount.com"
	tok, err := jwtutil.SignLabOIDCRS256(map[string]any{
		"aud":   "https://aud.example",
		"email": email,
		"sub":   email,
	})
	if err != nil {
		t.Fatal(err)
	}
	a := &authn.Authenticator{Tokens: memTokens{}}
	p, err := a.AuthenticateToken(tok)
	if err != nil {
		t.Fatal(err)
	}
	if p.IsRoot || p.Email != email {
		t.Fatalf("principal = %+v", p)
	}
	noneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"email":"` + email + `"}`))
	if _, err := a.AuthenticateToken(noneHeader + "." + payload + "."); err != authn.ErrInvalidToken {
		t.Fatalf("alg=none must be rejected: err=%v", err)
	}
}

func TestIsPublicPath(t *testing.T) {
	if !authn.IsPublicPath("/_noctaxris-gcp/health", false) {
		t.Fatal("health should be public")
	}
	if !authn.IsPublicPath("/_noctaxris-gcp/http-catcher", false) {
		t.Fatal("http-catcher dump should be public")
	}
	if !authn.IsPublicPath("/_noctaxris-gcp/http-catcher/push", false) {
		t.Fatal("http-catcher accept prefix should be public")
	}
	if !authn.IsPublicPath("/deliveries", false) || !authn.IsPublicPath("/deliveries/hook", false) {
		t.Fatal("deliveries alias should be public")
	}
	if authn.IsPublicPath("/deliveries/../v1/projects", false) {
		t.Fatal("deliveries path traversal must not skip auth")
	}
	if !authn.IsPublicPath("/identitytoolkit.googleapis.com/v1/accounts:signUp", false) {
		t.Fatal("Identity Toolkit client paths should be public")
	}
	if !authn.IsPublicPath("/v1/token", false) {
		t.Fatal("STS /v1/token should be public")
	}
	if !authn.IsPublicPath("/token", false) {
		t.Fatal("OAuth2 /token should be public")
	}
	if !authn.IsPublicPath("/oauth2/token", false) {
		t.Fatal("OAuth2 /oauth2/token should be public")
	}
	if authn.IsPublicPath("/token/../v1/projects", false) {
		t.Fatal("token path traversal must not skip auth")
	}
	if authn.IsPublicPath("/oauth2/token/../v1/projects", false) {
		t.Fatal("oauth2/token path traversal must not skip auth")
	}
	if !authn.IsPublicPath("/lb/p/fr/obj", false) {
		t.Fatal("expected public lb dataplane")
	}
	if !authn.IsPublicPath("/run/noctaxris-gcp-local/us-central1/web/", false) {
		t.Fatal("cloud run nested browser route should be public")
	}
	if authn.IsPublicPath("/run/../v1/projects", false) {
		t.Fatal("run prefix must not allow traversal into authenticated APIs")
	}
	if !authn.IsPublicPath("/cdn/dist-id/obj", false) {
		t.Fatal("expected public cdn edge")
	}
	if authn.IsPublicPath("/v1/projects", false) {
		t.Fatal("API path should require auth")
	}
	if authn.IsPublicPath("/identitytoolkit.googleapis.com/v1/projects/p/accounts", false) {
		t.Fatal("admin Identity Toolkit paths should require auth")
	}
	if !authn.IsPublicPath("/identitytoolkit.googleapis.com/v1/projects/p/tenants/open-t/accounts:signUp", false) {
		t.Fatal("tenant signUp should be public")
	}
	if !authn.IsPublicPath("/identitytoolkit.googleapis.com/v1/projects/p/tenants/open-t/accounts:signInWithPassword", false) {
		t.Fatal("tenant signInWithPassword should be public")
	}
	if authn.IsPublicPath("/identitytoolkit.googleapis.com/v1/projects/p/tenants/open-t/accounts", false) {
		t.Fatal("tenant admin paths should require auth")
	}
	// Prefix checks must use a cleaned path so /cdn/../ or /lb/../ cannot skip Bearer.
	if authn.IsPublicPath("/cdn/../v1/projects", false) {
		t.Fatal("cdn path traversal must not skip auth")
	}
	if authn.IsPublicPath("/lb/../storage/v1/b", false) {
		t.Fatal("lb path traversal must not skip auth")
	}
	if !authn.IsPublicPath("/cdn/dist/../dist/obj", false) {
		t.Fatal("cleaned cdn edge path should stay public")
	}
	if !authn.IsPublicPath("/_noctaxris-gcp/oidc-lab/.well-known/openid-configuration", false) {
		t.Fatal("oidc-lab discovery should be public")
	}
	if !authn.IsPublicPath("/_noctaxris-gcp/oidc-lab/.well-known/jwks.json", false) {
		t.Fatal("oidc-lab JWKS should be public")
	}
	if authn.IsPublicPath("/_noctaxris-gcp/oidc-lab/token", false) {
		t.Fatal("oidc-lab must not expose mint paths as public")
	}
	if !authn.IsPublicPath("/computeMetadata/v1/", false) {
		t.Fatal("computeMetadata root should be public")
	}
	if !authn.IsPublicPath("/computeMetadata/v1", false) {
		t.Fatal("computeMetadata without trailing slash should be public")
	}
	if !authn.IsPublicPath("/computeMetadata/v1/instance/service-accounts/default/token", false) {
		t.Fatal("computeMetadata token path should be public")
	}
	if authn.IsPublicPath("/computeMetadata/../v1/projects", false) {
		t.Fatal("computeMetadata path traversal must not skip auth")
	}
	if authn.IsPublicPath("/_lab/health", false) {
		t.Fatal("lab health must not be public when strip is off")
	}
	if !authn.IsPublicPath("/_lab/health", true) {
		t.Fatal("lab health should be public when strip is on")
	}
	if !authn.IsPublicPath("/_lab/ready", true) || !authn.IsPublicPath("/_lab/version", true) {
		t.Fatal("lab ready/version should be public when strip is on")
	}
	if authn.IsPublicPath("/_noctaxris-gcp/health", true) {
		t.Fatal("product health must not be public when strip is on")
	}
	if authn.IsPublicPath("/_noctaxris-gcp/ready", true) || authn.IsPublicPath("/_noctaxris-gcp/version", true) {
		t.Fatal("product ready/version must not be public when strip is on")
	}
	if !authn.IsInactiveHealthPath("/_noctaxris-gcp/health", true) {
		t.Fatal("product health inactive when strip on")
	}
	if !authn.IsInactiveHealthPath("/_lab/ready", false) {
		t.Fatal("lab ready inactive when strip off")
	}
	if authn.IsInactiveHealthPath("/_lab/health", true) {
		t.Fatal("active lab health must not be inactive")
	}
}

func TestIsPublicPathStripProductNeutralRoutes(t *testing.T) {
	if authn.IsPublicPath("/_noctaxris-gcp/http-catcher", true) ||
		authn.IsPublicPath("/_noctaxris-gcp/http-catcher/push", true) {
		t.Fatal("product http-catcher must not be public when strip is on")
	}
	if !authn.IsPublicPath("/_lab/http-catcher", true) ||
		!authn.IsPublicPath("/_lab/http-catcher/push", true) {
		t.Fatal("lab http-catcher must stay public when strip is on")
	}
	if !authn.IsPublicPath("/deliveries", true) || !authn.IsPublicPath("/deliveries/push", true) {
		t.Fatal("deliveries alias must stay public when strip is on")
	}
	if authn.IsPublicPath("/_noctaxris-gcp/oidc-lab/.well-known/jwks.json", true) {
		t.Fatal("product oidc-lab discovery must not be public when strip is on")
	}
	if !authn.IsPublicPath("/_lab/oidc-lab/.well-known/jwks.json", true) {
		t.Fatal("lab oidc-lab discovery must stay public when strip is on")
	}
	if !authn.IsInactiveStripPath("/_noctaxris-gcp/http-catcher", true) ||
		!authn.IsInactiveStripPath("/_noctaxris-gcp/oidc-lab/.well-known/openid-configuration", true) {
		t.Fatal("product public aliases should be inactive when strip is on")
	}
	if authn.IsInactiveStripPath("/_lab/http-catcher", true) ||
		authn.IsInactiveStripPath("/deliveries", true) {
		t.Fatal("neutral public aliases must stay active when strip is on")
	}
	if authn.IsInactiveStripPath("/_noctaxris-gcp/http-catcher", false) {
		t.Fatal("product http-catcher must stay active when strip is off")
	}
}
