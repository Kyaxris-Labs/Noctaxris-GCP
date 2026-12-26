package jwtutil_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/jwtutil"
)

func resetLabKeys(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		_ = jwtutil.ConfigureLabKeyFiles("", "")
	})
}

func TestLabKeysDefaultInMemoryStableAndDistinct(t *testing.T) {
	resetLabKeys(t)
	if err := jwtutil.ConfigureLabKeyFiles("", ""); err != nil {
		t.Fatal(err)
	}
	oidc1, err := jwtutil.LabOIDCPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	oidc2, err := jwtutil.LabOIDCPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	if !oidc1.Equal(oidc2) {
		t.Fatal("default lab OIDC key must stay stable within a process")
	}
	sa1, err := jwtutil.LabServiceAccountSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	sa2, err := jwtutil.LabServiceAccountSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	if !sa1.Equal(sa2) {
		t.Fatal("default service-account signing key must stay stable within a process")
	}
	if oidc1.PublicKey.Equal(&sa1.PublicKey) {
		t.Fatal("default lab OIDC and service-account signing keys must be distinct")
	}
	if oidc1.N.BitLen() != 2048 || sa1.N.BitLen() != 2048 {
		t.Fatalf("generated key sizes = %d/%d bits, want 2048", oidc1.N.BitLen(), sa1.N.BitLen())
	}
	saKid := jwtutil.LabServiceAccountSigningKeyID()
	if saKid == "" || saKid == jwtutil.LabOIDCKidForEnv() || saKid == jwtutil.LabOIDCKidStrip {
		t.Fatalf("service-account signing kid = %q", saKid)
	}
}

func TestConfigureLabKeyFilesPersistsAcrossReload(t *testing.T) {
	resetLabKeys(t)
	dir := t.TempDir()
	oidcPath := filepath.Join(dir, "oidc-lab-key.pem")
	saPath := filepath.Join(dir, "sa-signing-key.pem")
	if err := jwtutil.ConfigureLabKeyFiles(oidcPath, saPath); err != nil {
		t.Fatal(err)
	}
	oidc1, err := jwtutil.LabOIDCPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	sa1, err := jwtutil.LabServiceAccountSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	if oidc1.PublicKey.Equal(&sa1.PublicKey) {
		t.Fatal("persisted lab OIDC and service-account signing keys must be distinct")
	}
	tokenBeforeReload, err := jwtutil.SignLabOIDCRS256(map[string]any{"sub": "persist"})
	if err != nil {
		t.Fatal(err)
	}

	// Reloading the same files models a process restart against the same data root.
	if err := jwtutil.ConfigureLabKeyFiles(oidcPath, saPath); err != nil {
		t.Fatal(err)
	}
	oidc2, err := jwtutil.LabOIDCPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	sa2, err := jwtutil.LabServiceAccountSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	if !oidc1.Equal(oidc2) {
		t.Fatal("lab OIDC key changed across persisted reload")
	}
	if !sa1.Equal(sa2) {
		t.Fatal("service-account signing key changed across persisted reload")
	}
	jwks, err := jwtutil.MarshalLabOIDCJWKS()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jwtutil.VerifyCompactRS256(tokenBeforeReload, jwks); err != nil {
		t.Fatalf("token minted before reload must verify after reload: %v", err)
	}
	if runtime.GOOS != "windows" {
		for _, path := range []string{oidcPath, saPath} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("%s mode = %04o, want 0600", path, info.Mode().Perm())
			}
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tmp") {
			t.Fatalf("temp key file left behind: %s", entry.Name())
		}
	}
}

func TestConfigureLabKeyFilesRejectsInvalidExistingKey(t *testing.T) {
	resetLabKeys(t)
	dir := t.TempDir()
	oidcPath := filepath.Join(dir, "oidc-lab-key.pem")
	saPath := filepath.Join(dir, "sa-signing-key.pem")
	if err := os.WriteFile(oidcPath, []byte("not a PEM key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := jwtutil.ConfigureLabKeyFiles(oidcPath, saPath); err == nil {
		t.Fatal("invalid existing key file must fail closed")
	}
	got, err := os.ReadFile(oidcPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "not a PEM key" {
		t.Fatalf("invalid existing key file was overwritten: %q", got)
	}
	if _, err := os.Stat(saPath); !os.IsNotExist(err) {
		t.Fatalf("service-account key file should not be created after OIDC failure: %v", err)
	}
}

func TestConfigureLabKeyFilesLoadsPKCS1AndPKCS8(t *testing.T) {
	resetLabKeys(t)
	dir := t.TempDir()
	oidcPath := filepath.Join(dir, "oidc-lab-key.pem")
	saPath := filepath.Join(dir, "sa-signing-key.pem")
	oidcKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	saKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	oidcPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(oidcKey)})
	saDER, err := x509.MarshalPKCS8PrivateKey(saKey)
	if err != nil {
		t.Fatal(err)
	}
	saPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: saDER})
	if err := os.WriteFile(oidcPath, oidcPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(saPath, saPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := jwtutil.ConfigureLabKeyFiles(oidcPath, saPath); err != nil {
		t.Fatal(err)
	}
	gotOIDC, err := jwtutil.LabOIDCPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	gotSA, err := jwtutil.LabServiceAccountSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	if !gotOIDC.Equal(oidcKey) {
		t.Fatal("PKCS#1 lab OIDC key was not loaded")
	}
	if !gotSA.Equal(saKey) {
		t.Fatal("PKCS#8 service-account signing key was not loaded")
	}
}
