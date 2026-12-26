package jwtutil

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// LabOIDCKid is the key id published by the per-instance lab oidc-lab JWKS.
const LabOIDCKid = "noctaxris-gcp-oidc-lab"

// LabOIDCKidStrip is the lab-generic key id used when product branding is stripped.
const LabOIDCKidStrip = "lab-oidc-key"

const labServiceAccountSigningKeyID = "lab-sa-signing-key"

const labRSAKeyBits = 2048

// LabOIDCKidForStrip returns the kid for the requested branding mode.
func LabOIDCKidForStrip(strip bool) string {
	if strip {
		return LabOIDCKidStrip
	}
	return LabOIDCKid
}

func labOIDCKid() string {
	v := strings.TrimSpace(os.Getenv("NOCTAXRIS_GCP_STRIP_PRODUCT"))
	return LabOIDCKidForStrip(strings.EqualFold(v, "1") || strings.EqualFold(v, "true"))
}

// LabOIDCKidForEnv returns the active lab OIDC key id, honoring NOCTAXRIS_GCP_STRIP_PRODUCT.
func LabOIDCKidForEnv() string {
	return labOIDCKid()
}

// LabServiceAccountSigningKeyID returns the key id reported by IAM Credentials
// signBlob/signJwt. The backing key is separate from the lab OIDC issuer key
// and is never published in the lab OIDC JWKS.
func LabServiceAccountSigningKeyID() string {
	return labServiceAccountSigningKeyID
}

type labKeyStore struct {
	mu                 sync.Mutex
	oidcKey            *rsa.PrivateKey
	serviceAccountKey  *rsa.PrivateKey
	oidcPath           string
	serviceAccountPath string
}

var labKeys labKeyStore

// ConfigureLabKeyFiles configures persistent RSA signing key files for the
// process. Existing PKCS#1 or PKCS#8 RSA PEM files are loaded and normalized to
// mode 0600. Missing files are generated with crypto/rand (RSA 2048) and
// persisted atomically. An existing invalid file fails closed instead of being
// replaced. Passing two empty paths resets the process to lazy in-memory keys.
func ConfigureLabKeyFiles(oidcPath, saSignPath string) error {
	oidcPath = strings.TrimSpace(oidcPath)
	saSignPath = strings.TrimSpace(saSignPath)
	labKeys.mu.Lock()
	defer labKeys.mu.Unlock()
	if oidcPath == "" && saSignPath == "" {
		labKeys.oidcKey = nil
		labKeys.serviceAccountKey = nil
		labKeys.oidcPath = ""
		labKeys.serviceAccountPath = ""
		return nil
	}
	if oidcPath == "" || saSignPath == "" {
		return fmt.Errorf("jwt: both lab OIDC and service-account signing key paths are required")
	}
	oidcAbs, err := filepath.Abs(oidcPath)
	if err != nil {
		return fmt.Errorf("jwt: resolve lab OIDC signing key path: %w", err)
	}
	saAbs, err := filepath.Abs(saSignPath)
	if err != nil {
		return fmt.Errorf("jwt: resolve service-account signing key path: %w", err)
	}
	if oidcAbs == saAbs {
		return fmt.Errorf("jwt: lab OIDC and service-account signing keys must use distinct files")
	}
	oidcKey, err := loadOrCreateRSAKeyFile(oidcPath, "lab OIDC signing key")
	if err != nil {
		return err
	}
	saKey, err := loadOrCreateRSAKeyFile(saSignPath, "service-account signing key")
	if err != nil {
		return err
	}
	if oidcKey.PublicKey.Equal(&saKey.PublicKey) {
		return fmt.Errorf("jwt: lab OIDC and service-account signing keys must be distinct")
	}
	labKeys.oidcKey = oidcKey
	labKeys.serviceAccountKey = saKey
	labKeys.oidcPath = oidcPath
	labKeys.serviceAccountPath = saSignPath
	return nil
}

func labOIDCPrivateKeyLocked() (*rsa.PrivateKey, error) {
	if labKeys.oidcKey != nil {
		return labKeys.oidcKey, nil
	}
	if labKeys.oidcPath != "" {
		key, err := loadOrCreateRSAKeyFile(labKeys.oidcPath, "lab OIDC signing key")
		if err != nil {
			return nil, err
		}
		labKeys.oidcKey = key
		return key, nil
	}
	key, err := generateLabRSAKey("lab OIDC signing key")
	if err != nil {
		return nil, err
	}
	labKeys.oidcKey = key
	return key, nil
}

func labServiceAccountSigningKeyLocked() (*rsa.PrivateKey, error) {
	if labKeys.serviceAccountKey != nil {
		return labKeys.serviceAccountKey, nil
	}
	if labKeys.serviceAccountPath != "" {
		key, err := loadOrCreateRSAKeyFile(labKeys.serviceAccountPath, "service-account signing key")
		if err != nil {
			return nil, err
		}
		labKeys.serviceAccountKey = key
		return key, nil
	}
	key, err := generateLabRSAKey("service-account signing key")
	if err != nil {
		return nil, err
	}
	labKeys.serviceAccountKey = key
	return key, nil
}

// LabOIDCPrivateKey returns the lab OIDC RSA signing key. When no persistent
// key files are configured, a random RSA 2048 key is generated lazily once per
// process. The key survives restart only when ConfigureLabKeyFiles persisted it.
func LabOIDCPrivateKey() (*rsa.PrivateKey, error) {
	labKeys.mu.Lock()
	defer labKeys.mu.Unlock()
	return labOIDCPrivateKeyLocked()
}

// LabServiceAccountSigningKey returns the RSA signing key used by IAM
// Credentials signBlob/signJwt. It is distinct from the lab OIDC issuer key and
// is never published in the lab OIDC JWKS. When no persistent key files are
// configured, a random RSA 2048 key is generated lazily once per process.
func LabServiceAccountSigningKey() (*rsa.PrivateKey, error) {
	labKeys.mu.Lock()
	defer labKeys.mu.Unlock()
	return labServiceAccountSigningKeyLocked()
}

func generateLabRSAKey(label string) (*rsa.PrivateKey, error) {
	key, err := rsa.GenerateKey(rand.Reader, labRSAKeyBits)
	if err != nil {
		return nil, fmt.Errorf("jwt: generate %s: %w", label, err)
	}
	if err := key.Validate(); err != nil {
		return nil, fmt.Errorf("jwt: validate %s: %w", label, err)
	}
	return key, nil
}

func loadOrCreateRSAKeyFile(path, label string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("jwt: read %s file %s: %w", label, path, err)
		}
		key, err := generateLabRSAKey(label)
		if err != nil {
			return nil, err
		}
		if err := writeRSAKeyFileAtomic(path, key, label); err != nil {
			return nil, err
		}
		return key, nil
	}
	if err := ensureLabKeyFileMode(path, label); err != nil {
		return nil, err
	}
	return parseRSAKeyPEM(data, label, path)
}

func parseRSAKeyPEM(data []byte, label, path string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("jwt: %s file %s: no PEM block", label, path)
	}
	var key *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		parsed, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("jwt: %s file %s: parse PKCS#1 RSA key: %w", label, path, err)
		}
		key = parsed
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("jwt: %s file %s: parse PKCS#8 key: %w", label, path, err)
		}
		rsaKey, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("jwt: %s file %s: PKCS#8 key is not RSA", label, path)
		}
		key = rsaKey
	default:
		return nil, fmt.Errorf("jwt: %s file %s: unsupported PEM type %q", label, path, block.Type)
	}
	if err := key.Validate(); err != nil {
		return nil, fmt.Errorf("jwt: %s file %s: invalid RSA key: %w", label, path, err)
	}
	return key, nil
}

func writeRSAKeyFileAtomic(path string, key *rsa.PrivateKey, label string) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("jwt: encode %s: %w", label, err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("jwt: create %s directory %s: %w", label, dir, err)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("jwt: create temp %s file: %w", label, err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("jwt: chmod temp %s file: %w", label, err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("jwt: write temp %s file: %w", label, err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("jwt: sync temp %s file: %w", label, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("jwt: close temp %s file: %w", label, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("jwt: persist %s file %s: %w", label, path, err)
	}
	if err := ensureLabKeyFileMode(path, label); err != nil {
		return err
	}
	return nil
}

func ensureLabKeyFileMode(path, label string) error {
	if runtime.GOOS == "windows" {
		_ = os.Chmod(path, 0o600)
		return nil
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("jwt: chmod %s file %s to 0600: %w", label, path, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("jwt: stat %s file %s: %w", label, path, err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("jwt: %s file %s is not private (mode %04o)", label, path, info.Mode().Perm())
	}
	return nil
}

// SignLabOIDCRS256 signs claims with the lab OIDC RSA key (RS256, kid set).
// Rejects unsigned theatre: callers must not mint alg=none tokens.
func SignLabOIDCRS256(claims map[string]any) (string, error) {
	key, err := LabOIDCPrivateKey()
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("jwt: claims: %w", err)
	}
	return SignRS256(payload, key, labOIDCKid())
}

// MarshalLabOIDCJWKS returns JWKS JSON for the lab OIDC public key.
func MarshalLabOIDCJWKS() ([]byte, error) {
	key, err := LabOIDCPrivateKey()
	if err != nil {
		return nil, err
	}
	return MarshalJWKS(&key.PublicKey, labOIDCKid())
}
