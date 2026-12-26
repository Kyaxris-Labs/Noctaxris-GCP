package jwtutil

import (
	"fmt"
	"strings"
	"time"
)

// ServiceAccountIDTokenIssuer is the issuer claim for Google service-account
// OIDC ID tokens (IAM Credentials generateIdToken and Compute metadata /identity).
const ServiceAccountIDTokenIssuer = "https://accounts.google.com"

// ServiceAccountIDTokenOptions describes a Google-shaped service-account ID token.
type ServiceAccountIDTokenOptions struct {
	Subject                   string
	Email                     string
	Audience                  string
	IncludeEmail              bool
	IncludeOrganizationNumber bool
	OrganizationNumber        any
	ExtraGoogle               map[string]any
	Now                       time.Time
}

// SignServiceAccountOIDC builds a Google-shaped service-account OIDC ID token
// for Cloud Scheduler, Cloud Tasks, and Pub/Sub push delivery. It includes
// the documented iss, iat, exp, aud, sub, email, and email_verified claims.
func SignServiceAccountOIDC(email, audience string, now time.Time) (string, error) {
	email = strings.TrimSpace(email)
	audience = strings.TrimSpace(audience)
	if email == "" || audience == "" {
		return "", fmt.Errorf("jwt: email and audience required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return SignLabOIDCRS256(map[string]any{
		"iss":            ServiceAccountIDTokenIssuer,
		"iat":            now.Unix(),
		"exp":            now.Add(time.Hour).Unix(),
		"aud":            audience,
		"sub":            email,
		"email":          email,
		"email_verified": true,
	})
}

// SignServiceAccountIDToken builds an RS256 OIDC ID token for a service account
// using the per-instance lab OIDC key. Lifetime is one hour. Audience is required.
func SignServiceAccountIDToken(opts ServiceAccountIDTokenOptions) (string, error) {
	audience := strings.TrimSpace(opts.Audience)
	if audience == "" {
		return "", fmt.Errorf("jwt: audience required")
	}
	subject := strings.TrimSpace(opts.Subject)
	email := strings.TrimSpace(opts.Email)
	if subject == "" {
		subject = email
	}
	if subject == "" {
		return "", fmt.Errorf("jwt: subject required")
	}
	if opts.IncludeEmail && email == "" {
		return "", fmt.Errorf("jwt: email required")
	}
	now := opts.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	claims := map[string]any{
		"iss": ServiceAccountIDTokenIssuer,
		"iat": now.Unix(),
		"exp": now.Add(time.Hour).Unix(),
		"aud": audience,
		"sub": subject,
		"azp": subject,
	}
	if opts.IncludeEmail {
		claims["email"] = email
		claims["email_verified"] = true
	}
	google := make(map[string]any, len(opts.ExtraGoogle)+1)
	for k, v := range opts.ExtraGoogle {
		google[k] = v
	}
	if opts.IncludeOrganizationNumber {
		google["organization_number"] = opts.OrganizationNumber
	}
	if len(google) > 0 {
		claims["google"] = google
	}
	return SignLabOIDCRS256(claims)
}
