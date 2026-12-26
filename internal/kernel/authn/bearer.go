package authn

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	urlpath "path"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/jwtutil"
)

// ErrUnauthenticated is returned when Bearer credentials are missing.
var ErrUnauthenticated = errors.New("unauthenticated")

// ErrInvalidToken is returned when a supplied Bearer credential is malformed,
// unknown, or expired.
var ErrInvalidToken = errors.New("invalid authentication credentials")

// Principal is an authenticated caller.
type Principal struct {
	Email  string
	IsRoot bool
	// Scopes carries explicit OAuth scopes registered for the token. A nil or
	// empty slice means the token is unscoped and keeps full compatibility access.
	Scopes []string
}

// HasExplicitScopes reports whether the principal is restricted by explicit OAuth scopes.
func (p Principal) HasExplicitScopes() bool { return len(p.Scopes) > 0 }

// TokenLookup resolves a registered access token hash to a principal email.
// Returns sql.ErrNoRows-shaped absence via ( "", false, nil ) or an error.
type TokenLookup interface {
	LookupAccessToken(tokenHash string, now time.Time) (principalEmail string, ok bool, err error)
}

// ScopeLookup optionally resolves explicit OAuth scopes registered for a token hash.
// found=false means the token was minted without explicit scopes (full access compatibility).
type ScopeLookup interface {
	LookupAccessTokenScopes(tokenHash string) (scopes []string, found bool, err error)
}

// ToolkitUserStatus reports whether an Identity Toolkit localId is disabled.
// ok=false means the user row is missing.
type ToolkitUserStatus interface {
	ToolkitUserDisabled(localID string) (disabled bool, ok bool, err error)
}

// Authenticator validates Authorization: Bearer tokens.
type Authenticator struct {
	RootServiceAccount string
	RootAccessToken    string
	Tokens             TokenLookup
	ToolkitUsers       ToolkitUserStatus
	Now                func() time.Time
}

// AuthenticateRequest extracts and validates the Bearer token from r.
func (a *Authenticator) AuthenticateRequest(r *http.Request) (Principal, error) {
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(raw, "Basic ") && (r.URL.Path == "/v2" || strings.HasPrefix(r.URL.Path, "/v2/")) {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(raw, "Basic ")))
		if err == nil {
			user, pass, ok := strings.Cut(string(decoded), ":")
			if ok && (user == "oauth2accesstoken" || user == "oauth2" || user == "_token") && strings.TrimSpace(pass) != "" {
				return a.AuthenticateToken(strings.TrimSpace(pass))
			}
		}
		return Principal{}, ErrInvalidToken
	}
	if raw == "" {
		if token := strings.TrimSpace(r.URL.Query().Get("access_token")); token != "" {
			return a.AuthenticateToken(token)
		}
		return Principal{}, ErrUnauthenticated
	}
	const prefix = "bearer "
	if len(raw) < len(prefix) || !strings.EqualFold(raw[:len(prefix)], prefix) {
		return Principal{}, ErrUnauthenticated
	}
	token := strings.TrimSpace(raw[len(prefix):])
	if token == "" {
		return Principal{}, ErrUnauthenticated
	}
	return a.AuthenticateToken(token)
}

// AuthenticateToken validates a raw bearer token string.
func (a *Authenticator) AuthenticateToken(token string) (Principal, error) {
	if a.RootAccessToken != "" && token == a.RootAccessToken {
		email := a.RootServiceAccount
		if email == "" {
			email = "root"
		}
		return Principal{Email: email, IsRoot: true}, nil
	}
	if a.Tokens == nil {
		if p, ok := labOIDCPrincipal(token); ok {
			return p, nil
		}
		if p, ok := identityToolkitPrincipalWithStatus(token, a.ToolkitUsers); ok {
			return p, nil
		}
		return Principal{}, ErrInvalidToken
	}
	now := time.Now().UTC()
	if a.Now != nil {
		now = a.Now()
	}
	tokenHash := HashToken(token)
	email, ok, err := a.Tokens.LookupAccessToken(tokenHash, now)
	if err != nil {
		return Principal{}, err
	}
	if !ok || email == "" {
		if p, ok := labOIDCPrincipal(token); ok {
			return p, nil
		}
		if p, ok := identityToolkitPrincipalWithStatus(token, a.ToolkitUsers); ok {
			return p, nil
		}
		return Principal{}, ErrInvalidToken
	}
	p := Principal{Email: email, IsRoot: false}
	if scoped, ok := a.Tokens.(ScopeLookup); ok {
		scopes, found, serr := scoped.LookupAccessTokenScopes(tokenHash)
		if serr != nil {
			return Principal{}, serr
		}
		if found && len(scopes) > 0 {
			p.Scopes = append([]string(nil), scopes...)
		}
	}
	return p, nil
}

// labOIDCPrincipal accepts RS256 lab OIDC JWTs (jose; alg=none rejected).
// Used by Scheduler/Tasks oidcToken dispatch into emulator APIs.
func labOIDCPrincipal(token string) (Principal, bool) {
	if strings.Count(token, ".") != 2 {
		return Principal{}, false
	}
	jwks, err := jwtutil.MarshalLabOIDCJWKS()
	if err != nil {
		return Principal{}, false
	}
	claims, err := jwtutil.VerifyCompactRS256(token, jwks)
	if err != nil {
		return Principal{}, false
	}
	email := strings.TrimSpace(jwtutil.ClaimString(claims, "email"))
	if email == "" {
		email = strings.TrimSpace(jwtutil.ClaimString(claims, "sub"))
	}
	if email == "" || !strings.Contains(email, "@") {
		return Principal{}, false
	}
	return Principal{Email: email, IsRoot: false}, true
}

func identityToolkitPrincipal(token string) (Principal, bool) {
	return identityToolkitPrincipalWithStatus(token, nil)
}

func identityToolkitPrincipalWithStatus(token string, users ToolkitUserStatus) (Principal, bool) {
	uid, ok := LabIdentityToolkitUID(token)
	if !ok {
		return Principal{}, false
	}
	if users != nil {
		disabled, found, err := users.ToolkitUserDisabled(uid)
		if err != nil {
			return Principal{}, false
		}
		if found && disabled {
			return Principal{}, false
		}
	}
	// Namespace every Toolkit localId so raw values cannot mint wif: / SA principals.
	return Principal{Email: toolkitPrincipalEmail(uid), IsRoot: false}, true
}

// toolkitPrincipalEmail returns the IAM member form for an Identity Toolkit localId.
// Always uses the user: prefix (idempotent if already prefixed).
func toolkitPrincipalEmail(localID string) string {
	localID = strings.TrimSpace(localID)
	if localID == "" {
		return ""
	}
	if strings.HasPrefix(localID, "user:") {
		return localID
	}
	return "user:" + localID
}

// HashToken returns the hex-encoded SHA-256 digest of token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// IsInactiveHealthPath reports ops probe paths that must 404 without auth
// when they are not the active strip/product trio.
func IsInactiveHealthPath(raw string, stripProduct bool) bool {
	if raw == "" {
		return false
	}
	path := urlpath.Clean(raw)
	switch path {
	case "/_noctaxris-gcp/health", "/_noctaxris-gcp/ready", "/_noctaxris-gcp/version":
		return stripProduct
	case "/_lab/health", "/_lab/ready", "/_lab/version":
		return !stripProduct
	default:
		return false
	}
}

// IsInactiveStripPath reports product-prefixed public paths that must 404
// without auth when stripProduct is on, plus inactive ops probe aliases.
func IsInactiveStripPath(raw string, stripProduct bool) bool {
	if IsInactiveHealthPath(raw, stripProduct) {
		return true
	}
	if !stripProduct || raw == "" {
		return false
	}
	path := urlpath.Clean(raw)
	if path == "/_noctaxris-gcp/http-catcher" || strings.HasPrefix(path, "/_noctaxris-gcp/http-catcher/") {
		return true
	}
	return strings.HasPrefix(path, "/_noctaxris-gcp/oidc-lab/.well-known/")
}

// IsPublicPath reports whether path skips authentication.
// When stripProduct is true, only /_lab/health|ready|version are public for ops probes;
// product /_noctaxris-gcp/health|ready|version are not. Product-prefixed public
// catcher and oidc-lab discovery/JWKS routes are not public with stripProduct;
// their neutral /_lab/... aliases and /deliveries stay public.
// The path is cleaned first so prefix checks cannot be bypassed with /cdn/../… or /lb/../….
func IsPublicPath(raw string, stripProduct bool) bool {
	if raw == "" {
		return false
	}
	path := urlpath.Clean(raw)
	if path == "." || !strings.HasPrefix(path, "/") {
		return false
	}
	switch path {
	case "/_noctaxris-gcp/health", "/_noctaxris-gcp/ready", "/_noctaxris-gcp/version":
		return !stripProduct
	case "/_lab/health", "/_lab/ready", "/_lab/version":
		return stripProduct
	case "/v1/token", // STS token exchange (subject_token authenticates)
		"/token",                               // OAuth2 SA key JWT grant (assertion authenticates)
		"/oauth2/token",                        // accounts.google.com OAuth2 token alias (assertion authenticates)
		"/v2/token",                            // Docker Registry v2 Bearer token grant (Basic/Bearer authenticates)
		"/securetoken.googleapis.com/v1/token": // Identity Toolkit refresh-token exchange
		return true
	default:
		// Lab HTTP catcher accept + dump (Pub/Sub / Eventarc / Scheduler / Tasks theatre).
		if path == "/_noctaxris-gcp/http-catcher" || strings.HasPrefix(path, "/_noctaxris-gcp/http-catcher/") {
			return !stripProduct
		}
		if path == "/_lab/http-catcher" || strings.HasPrefix(path, "/_lab/http-catcher/") {
			return true
		}
		if path == "/deliveries" || strings.HasPrefix(path, "/deliveries/") {
			return true
		}
		// Identity Toolkit client auth methods (Firebase Auth emulator shape).
		if strings.HasPrefix(path, "/identitytoolkit.googleapis.com/v1/accounts") {
			return true
		}
		if identityToolkitTenantClientPath(path) {
			return true
		}
		// Lab load balancer and CDN edge dataplane (intentional public GET/HEAD).
		if strings.HasPrefix(path, "/lb/") || strings.HasPrefix(path, "/cdn/") {
			return true
		}
		// Cloud Run nested HTTP browser route (served only while a nested container is up).
		if strings.HasPrefix(path, "/run/") {
			return true
		}
		// Cloud Run service :invoke is an IAM-gated data-plane call. It must
		// accept anonymous callers so allUsers invoker bindings can evaluate.
		if isCloudRunInvokePath(path) {
			return true
		}
		// oidc-lab discovery/JWKS (STS verify self-fetch must not require Bearer).
		if strings.HasPrefix(path, "/_noctaxris-gcp/oidc-lab/.well-known/") {
			return !stripProduct
		}
		if strings.HasPrefix(path, "/_lab/oidc-lab/.well-known/") {
			return true
		}
		if strings.HasPrefix(path, "/computeMetadata/v1") {
			return true
		}
		return false
	}
}

func isCloudRunInvokePath(path string) bool {
	parts := strings.Split(path, "/")
	if len(parts) != 8 || (parts[1] != "v2" && parts[1] != "v1") {
		return false
	}
	if parts[2] != "projects" || parts[4] != "locations" || parts[6] != "services" {
		return false
	}
	if parts[3] == "" || parts[5] == "" {
		return false
	}
	service, action, ok := strings.Cut(parts[7], ":")
	return ok && service != "" && action == "invoke" && !strings.Contains(service, ":")
}

func identityToolkitTenantClientPath(path string) bool {
	const prefix = "/identitytoolkit.googleapis.com/v1/projects/"
	const marker = "/tenants/"
	for _, suffix := range []string{"/accounts:signUp", "/accounts:signInWithPassword"} {
		if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
			continue
		}
		rest := strings.TrimSuffix(strings.TrimPrefix(path, prefix), suffix)
		project, tenant, ok := strings.Cut(rest, marker)
		if !ok || project == "" || tenant == "" {
			continue
		}
		if !strings.Contains(project, "/") && !strings.Contains(tenant, "/") {
			return true
		}
	}
	return false
}
