package iam

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/gcperrors"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

// GrantTypeJWTBearer is the OAuth 2.0 JWT bearer assertion grant type.
const GrantTypeJWTBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer"

const (
	oauthAccessTokenTTL = time.Hour
	oauthMaxClockSkew   = 5 * time.Minute
	oauthMaxJWTLIfe     = time.Hour
)

// MountOAuth registers Google-shaped OAuth token endpoints for SA JWT bearer grants.
// POST /token and POST /oauth2/token are public (key possession authenticates).
// VPC-SC is not applied (matches real oauth2 token URI key-possession mint).
func (h *Handler) MountOAuth(mux *http.ServeMux) {
	mux.HandleFunc("POST /token", h.oauthJWTBearerToken)
	mux.HandleFunc("POST /oauth2/token", h.oauthJWTBearerToken)
}

func (h *Handler) oauthJWTBearerToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	grantType, assertion, requestScope := parseOAuthTokenForm(r)
	if grantType != GrantTypeJWTBearer {
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "Invalid grant_type; expected "+GrantTypeJWTBearer)
		return
	}
	if strings.TrimSpace(assertion) == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "assertion is required")
		return
	}

	saEmail, jwtScopes, err := h.verifySAJWTBearerWithScopes(assertion, oauthRequestHosts(r)...)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Invalid JWT: "+strings.TrimPrefix(err.Error(), "oauth jwt: "))
		return
	}
	requestScopes := authn.NormalizeScopes([]string{requestScope})
	if len(requestScopes) > 0 {
		if err := authn.ValidateOAuthScopes(requestScopes); err != nil {
			writeOAuthError(w, http.StatusBadRequest, "invalid_scope", "Invalid scope")
			return
		}
	}
	effectiveScopes := requestScopes
	if len(effectiveScopes) == 0 {
		effectiveScopes = authn.NormalizeScopes(jwtScopes)
	}
	sa, ok, err := h.Store.GetServiceAccount(saEmail)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok || sa.DeletedAt != "" || sa.Disabled {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Invalid JWT: unknown or disabled service account")
		return
	}

	token := newAccessToken()
	expire := h.now().Add(oauthAccessTokenTTL)
	if err := h.Store.PutAccessTokenWithScopes(authn.HashToken(token), sa.Email, expire, effectiveScopes); err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": token,
		"token_type":   "Bearer",
		"expires_in":   int(oauthAccessTokenTTL / time.Second),
	})
}

// writeOAuthError writes an RFC 6749 token endpoint error response.
func writeOAuthError(w http.ResponseWriter, status int, code, description string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	body := map[string]any{"error": code}
	if description != "" {
		body["error_description"] = description
	}
	_ = json.NewEncoder(w).Encode(body)
}

func parseOAuthTokenForm(r *http.Request) (grantType, assertion, scope string) {
	ct := r.Header.Get("Content-Type")
	if strings.Contains(ct, "application/json") {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			return "", "", ""
		}
		var req struct {
			GrantType      string          `json:"grant_type"`
			GrantTypeCamel string          `json:"grantType"`
			Assertion      string          `json:"assertion"`
			Scope          stringListValue `json:"scope"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			return "", "", ""
		}
		return firstNonEmpty(req.GrantType, req.GrantTypeCamel), strings.TrimSpace(req.Assertion), strings.TrimSpace(strings.Join(req.Scope, " "))
	}
	_ = r.ParseForm()
	vals := r.Form
	if vals == nil {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		vals, _ = url.ParseQuery(string(raw))
	}
	return vals.Get("grant_type"), strings.TrimSpace(vals.Get("assertion")), strings.TrimSpace(strings.Join(vals["scope"], " "))
}

func (h *Handler) verifySAJWTBearer(assertion string) (saEmail string, err error) {
	saEmail, _, err = h.verifySAJWTBearerWithScopes(assertion)
	return saEmail, err
}

func (h *Handler) verifySAJWTBearerWithScopes(assertion string, requestHosts ...string) (saEmail string, scopes []string, err error) {
	header, claims, signingInput, sig, err := parseCompactJWT(assertion)
	if err != nil {
		return "", nil, err
	}
	if !strings.EqualFold(header.Alg, "RS256") {
		return "", nil, fmt.Errorf("oauth jwt: alg must be RS256")
	}
	iss := claimString(claims, "iss")
	sub := claimString(claims, "sub")
	// google-auth / gcloud SA JWT grants often omit sub and only set iss.
	if sub == "" {
		sub = iss
	}
	if iss == "" || iss != sub {
		return "", nil, fmt.Errorf("oauth jwt: iss and sub must equal an SA email")
	}
	sa, ok, err := h.Store.GetServiceAccount(iss)
	if err != nil {
		return "", nil, err
	}
	if !ok || sa.DeletedAt != "" || sa.Disabled || sa.Email != iss {
		return "", nil, fmt.Errorf("oauth jwt: unknown service account")
	}
	if !oauthJWTAudienceOK(claims, requestHosts...) {
		return "", nil, fmt.Errorf("oauth jwt: aud not allowed")
	}
	now := h.now().UTC()
	if err := validateOAuthJWTTime(claims, now); err != nil {
		return "", nil, err
	}
	scopes, err = oauthJWTClaimScopes(claims)
	if err != nil {
		return "", nil, err
	}

	kid := strings.TrimSpace(header.Kid)
	if kid == "" {
		kid = strings.TrimSpace(claimString(claims, "kid"))
	}
	if kid == "" {
		kid = strings.TrimSpace(claimString(claims, "private_key_id"))
	}

	keys, err := h.Store.ListServiceAccountKeys(sa.Email)
	if err != nil {
		return "", nil, err
	}
	if len(keys) == 0 {
		return "", nil, fmt.Errorf("oauth jwt: no keys")
	}

	ordered := orderSAKeysForJWT(keys, kid)
	for _, k := range ordered {
		pub, ok := h.rsaPublicFromSealedKey(k)
		if !ok {
			continue
		}
		sum := sha256.Sum256([]byte(signingInput))
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err == nil {
			return sa.Email, scopes, nil
		}
	}
	return "", nil, fmt.Errorf("oauth jwt: signature invalid")
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

func parseCompactJWT(token string) (jwtHeader, map[string]any, string, []byte, error) {
	token = strings.TrimSpace(token)
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return jwtHeader{}, nil, "", nil, fmt.Errorf("oauth jwt: not a compact JWT")
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return jwtHeader{}, nil, "", nil, fmt.Errorf("oauth jwt: header decode: %w", err)
	}
	var header jwtHeader
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return jwtHeader{}, nil, "", nil, fmt.Errorf("oauth jwt: header json: %w", err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return jwtHeader{}, nil, "", nil, fmt.Errorf("oauth jwt: payload decode: %w", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return jwtHeader{}, nil, "", nil, fmt.Errorf("oauth jwt: claims: %w", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return jwtHeader{}, nil, "", nil, fmt.Errorf("oauth jwt: sig decode: %w", err)
	}
	return header, claims, parts[0] + "." + parts[1], sig, nil
}

func validateOAuthJWTTime(claims map[string]any, now time.Time) error {
	exp, ok := claimUnixSeconds(claims, "exp")
	if !ok {
		return fmt.Errorf("oauth jwt: exp required")
	}
	nowUnix := now.Unix()
	if nowUnix >= exp {
		return fmt.Errorf("oauth jwt: expired")
	}
	if exp > nowUnix+int64(oauthMaxJWTLIfe/time.Second)+int64(oauthMaxClockSkew/time.Second) {
		return fmt.Errorf("oauth jwt: exp too far")
	}
	iat, ok := claimUnixSeconds(claims, "iat")
	if !ok {
		return fmt.Errorf("oauth jwt: iat required")
	}
	if iat > nowUnix+int64(oauthMaxClockSkew/time.Second) {
		return fmt.Errorf("oauth jwt: iat far future")
	}
	if exp-iat > int64(oauthMaxJWTLIfe/time.Second)+int64(oauthMaxClockSkew/time.Second) {
		return fmt.Errorf("oauth jwt: lifetime too long")
	}
	if claimNotYetValid(claims, now) {
		return fmt.Errorf("oauth jwt: not yet valid")
	}
	return nil
}

// validateOAuthJWTScope rejects scopes that are not Google OAuth 2.0 scopes.
// The claim is optional for lab compatibility: service-account grant callers
// that omit it run with the full lab scope, but a present value must be
// well-formed.
func validateOAuthJWTScope(claims map[string]any) error {
	_, err := oauthJWTClaimScopes(claims)
	return err
}

func oauthJWTClaimScopes(claims map[string]any) ([]string, error) {
	var scopes []string
	switch v := claims["scope"].(type) {
	case nil:
		return nil, nil
	case string:
		scopes = strings.Fields(v)
	case []any:
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("oauth jwt: invalid scope")
			}
			scopes = append(scopes, strings.Fields(s)...)
		}
	case []string:
		for _, s := range v {
			scopes = append(scopes, strings.Fields(s)...)
		}
	default:
		return nil, fmt.Errorf("oauth jwt: invalid scope")
	}
	scopes = authn.NormalizeScopes(scopes)
	for _, scope := range scopes {
		if err := authn.ValidateOAuthScopeSyntax(scope); err != nil {
			return nil, fmt.Errorf("oauth jwt: invalid scope %q", scope)
		}
	}
	return scopes, nil
}

func oauthRequestHosts(r *http.Request) []string {
	var hosts []string
	for _, raw := range []string{r.Host, r.Header.Get("X-Forwarded-Host")} {
		for _, part := range strings.Split(raw, ",") {
			if host := strings.TrimSpace(part); host != "" {
				hosts = append(hosts, host)
			}
		}
	}
	return hosts
}

func oauthJWTAudienceOK(claims map[string]any, requestHosts ...string) bool {
	for _, aud := range claimAudienceList(claims) {
		if oauthAudienceAllowed(aud, requestHosts...) {
			return true
		}
	}
	return false
}

func oauthAudienceAllowed(aud string, requestHosts ...string) bool {
	aud = strings.TrimSpace(aud)
	switch aud {
	case "https://oauth2.googleapis.com/token",
		"https://www.googleapis.com/oauth2/v4/token",
		"https://accounts.google.com/o/oauth2/token",
		"/token",
		"/oauth2/token":
		return true
	}
	u, err := url.Parse(aud)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	p := path.Clean("/" + strings.TrimPrefix(u.Path, "/"))
	if p != "/token" && p != "/oauth2/token" {
		return false
	}
	// A token_uri rewritten to this listener uses the public host:port in its
	// audience. Accept the request's own host as well as loopback/engine hosts.
	if oauthLabAudienceHost(u.Hostname()) {
		return true
	}
	for _, requestHost := range requestHosts {
		if oauthAudienceHostMatches(u.Host, requestHost) {
			return true
		}
	}
	return false
}

func oauthAudienceHostMatches(audHost, requestHost string) bool {
	audHost = strings.TrimSpace(audHost)
	requestHost = strings.TrimSpace(requestHost)
	if audHost == "" || requestHost == "" {
		return false
	}
	if strings.EqualFold(audHost, requestHost) {
		return true
	}
	audURL, err := url.Parse("http://" + audHost)
	if err != nil {
		return false
	}
	reqURL, err := url.Parse("http://" + requestHost)
	if err != nil {
		return false
	}
	return audURL.Hostname() != "" &&
		strings.EqualFold(audURL.Hostname(), reqURL.Hostname())
}

func oauthLabAudienceHost(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "127.0.0.1", "localhost", "::1", "host.docker.internal":
		return true
	default:
		return false
	}
}

func orderSAKeysForJWT(keys []store.ServiceAccountKey, preferKeyID string) []store.ServiceAccountKey {
	if preferKeyID == "" || len(keys) < 2 {
		return keys
	}
	out := make([]store.ServiceAccountKey, 0, len(keys))
	var rest []store.ServiceAccountKey
	for _, k := range keys {
		if saKeyIDFromName(k.Name) == preferKeyID {
			out = append(out, k)
			continue
		}
		rest = append(rest, k)
	}
	return append(out, rest...)
}

func saKeyIDFromName(name string) string {
	idx := strings.LastIndex(name, "/keys/")
	if idx < 0 {
		return ""
	}
	return name[idx+len("/keys/"):]
}

func (h *Handler) rsaPublicFromSealedKey(k store.ServiceAccountKey) (*rsa.PublicKey, bool) {
	plain, err := h.Store.Unseal(k.PrivateKeyData)
	if err != nil {
		return nil, false
	}
	var cred struct {
		PrivateKey   string `json:"private_key"`
		PrivateKeyID string `json:"private_key_id"`
	}
	if err := json.Unmarshal(plain, &cred); err != nil {
		return nil, false
	}
	pub, err := rsaPublicFromPKCS8PEM(cred.PrivateKey)
	if err != nil {
		return nil, false
	}
	return pub, true
}

func rsaPublicFromPKCS8PEM(pemStr string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, fmt.Errorf("no PEM block")
	}
	if block.Type != "PRIVATE KEY" && block.Type != "RSA PRIVATE KEY" {
		return nil, fmt.Errorf("unexpected PEM type %q", block.Type)
	}
	keyAny, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		// Accept PKCS#1 for older fixtures if present.
		if pk, err2 := x509.ParsePKCS1PrivateKey(block.Bytes); err2 == nil {
			return &pk.PublicKey, nil
		}
		return nil, err
	}
	priv, ok := keyAny.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("not RSA private key")
	}
	return &priv.PublicKey, nil
}
