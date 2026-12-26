package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

const accessTokenScopesSchema = `
CREATE TABLE IF NOT EXISTS access_token_scopes (
  token_hash TEXT PRIMARY KEY,
  scopes_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS access_tokens_clear_scopes
AFTER INSERT ON access_tokens
BEGIN
  DELETE FROM access_token_scopes WHERE token_hash = NEW.token_hash;
END;
`

type scopeTableState struct {
	once sync.Once
	err  error
}

var scopeTableStates sync.Map

func (s *Store) ensureAccessTokenScopes() error {
	if s == nil || s.db == nil {
		return fmt.Errorf("store not open")
	}
	stateAny, _ := scopeTableStates.LoadOrStore(s, &scopeTableState{})
	state := stateAny.(*scopeTableState)
	state.once.Do(func() {
		_, state.err = s.db.Exec(accessTokenScopesSchema)
	})
	return state.err
}

func normalizeTokenScopes(scopes []string) []string {
	seen := make(map[string]struct{}, len(scopes))
	out := make([]string, 0, len(scopes))
	for _, raw := range scopes {
		for _, field := range strings.Fields(raw) {
			if _, ok := seen[field]; ok {
				continue
			}
			seen[field] = struct{}{}
			out = append(out, field)
		}
	}
	return out
}

// PutAccessTokenScopes persists explicit OAuth scopes for a registered token hash.
// An empty scope list removes any stored restriction (unscoped tokens retain full
// compatibility access).
func (s *Store) PutAccessTokenScopes(tokenHash string, scopes []string) error {
	if err := s.ensureAccessTokenScopes(); err != nil {
		return err
	}
	tokenHash = strings.TrimSpace(tokenHash)
	if tokenHash == "" {
		return fmt.Errorf("token hash required")
	}
	normalized := normalizeTokenScopes(scopes)
	if len(normalized) == 0 {
		_, err := s.db.Exec(`DELETE FROM access_token_scopes WHERE token_hash = ?`, tokenHash)
		return err
	}
	raw, err := json.Marshal(normalized)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT OR REPLACE INTO access_token_scopes (token_hash, scopes_json, updated_at) VALUES (?, ?, ?)`,
		tokenHash, string(raw), time.Now().UTC().Format(time.RFC3339Nano),
	)
	return err
}

// LookupAccessTokenScopes resolves explicit OAuth scopes stored for a token hash.
// found=false means the token has no explicit scope restriction (full access).
func (s *Store) LookupAccessTokenScopes(tokenHash string) (scopes []string, found bool, err error) {
	if err := s.ensureAccessTokenScopes(); err != nil {
		return nil, false, err
	}
	var raw string
	err = s.db.QueryRow(
		`SELECT scopes_json FROM access_token_scopes WHERE token_hash = ?`,
		strings.TrimSpace(tokenHash),
	).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if err := json.Unmarshal([]byte(raw), &scopes); err != nil {
		return nil, false, fmt.Errorf("parse access token scopes: %w", err)
	}
	scopes = normalizeTokenScopes(scopes)
	if len(scopes) == 0 {
		return nil, false, nil
	}
	return scopes, true, nil
}

// DeleteAccessTokenScopes removes any explicit scope restriction for tokenHash.
func (s *Store) DeleteAccessTokenScopes(tokenHash string) error {
	if err := s.ensureAccessTokenScopes(); err != nil {
		return err
	}
	_, err := s.db.Exec(
		`DELETE FROM access_token_scopes WHERE token_hash = ?`,
		strings.TrimSpace(tokenHash),
	)
	return err
}

// PutAccessTokenWithScopes registers a hashed bearer token and, when scopes are
// supplied, persists the explicit OAuth scope list for it.
func (s *Store) PutAccessTokenWithScopes(tokenHash, principalEmail string, expiresAt time.Time, scopes []string) error {
	if err := s.ensureAccessTokenScopes(); err != nil {
		return err
	}
	if err := s.PutAccessToken(tokenHash, principalEmail, expiresAt); err != nil {
		return err
	}
	normalized := normalizeTokenScopes(scopes)
	if len(normalized) == 0 {
		return nil
	}
	return s.PutAccessTokenScopes(tokenHash, normalized)
}
