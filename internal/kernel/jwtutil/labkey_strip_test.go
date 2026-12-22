package jwtutil_test

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/jwtutil"
)

func TestLabOIDCKidStripProduct(t *testing.T) {
	t.Setenv("NOCTAXRIS_GCP_STRIP_PRODUCT", "1")
	tok, err := jwtutil.SignLabOIDCRS256(map[string]any{"sub": "lab"})
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("token segments = %d", len(parts))
	}
	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var header map[string]any
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		t.Fatal(err)
	}
	if header["kid"] != jwtutil.LabOIDCKidStrip {
		t.Fatalf("token kid = %v want %q", header["kid"], jwtutil.LabOIDCKidStrip)
	}
	jwksRaw, err := jwtutil.MarshalLabOIDCJWKS()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(jwksRaw)), "noctaxris") {
		t.Fatalf("stripped JWKS leaks product branding: %s", jwksRaw)
	}
	var jwks struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(jwksRaw, &jwks); err != nil {
		t.Fatal(err)
	}
	if len(jwks.Keys) != 1 || jwks.Keys[0].Kid != jwtutil.LabOIDCKidStrip {
		t.Fatalf("jwks kid = %+v want %q", jwks.Keys, jwtutil.LabOIDCKidStrip)
	}
}

func TestLabOIDCKidDefaultKeepsProduct(t *testing.T) {
	t.Setenv("NOCTAXRIS_GCP_STRIP_PRODUCT", "")
	if got := jwtutil.LabOIDCKidForStrip(false); got != jwtutil.LabOIDCKid {
		t.Fatalf("default kid = %q want %q", got, jwtutil.LabOIDCKid)
	}
	if got := jwtutil.LabOIDCKidForStrip(true); got != jwtutil.LabOIDCKidStrip {
		t.Fatalf("strip kid = %q want %q", got, jwtutil.LabOIDCKidStrip)
	}
}
