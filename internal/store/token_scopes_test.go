package store_test

import (
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
)

func TestAccessTokenScopesPersistAndDefaultToUnscoped(t *testing.T) {
	st := openTestStore(t)
	expire := time.Now().UTC().Add(time.Hour)

	unscoped := "unscoped-token"
	if err := st.PutAccessToken(authn.HashToken(unscoped), "a@example.com", expire); err != nil {
		t.Fatal(err)
	}
	scopes, found, err := st.LookupAccessTokenScopes(authn.HashToken(unscoped))
	if err != nil || found || len(scopes) != 0 {
		t.Fatalf("unscoped lookup: scopes=%v found=%v err=%v", scopes, found, err)
	}

	const (
		readOnly = "https://www.googleapis.com/auth/devstorage.read_only"
		pubsub   = "https://www.googleapis.com/auth/pubsub"
	)
	scoped := "scoped-token"
	if err := st.PutAccessTokenWithScopes(authn.HashToken(scoped), "b@example.com", expire, []string{readOnly, pubsub}); err != nil {
		t.Fatalf("put scoped token: %v", err)
	}
	email, ok, err := st.LookupAccessToken(authn.HashToken(scoped), time.Now().UTC())
	if err != nil || !ok || email != "b@example.com" {
		t.Fatalf("lookup access token: email=%q ok=%v err=%v", email, ok, err)
	}
	scopes, found, err = st.LookupAccessTokenScopes(authn.HashToken(scoped))
	if err != nil || !found {
		t.Fatalf("scoped lookup: scopes=%v found=%v err=%v", scopes, found, err)
	}
	if len(scopes) != 2 || scopes[0] != readOnly || scopes[1] != pubsub {
		t.Fatalf("scoped lookup scopes=%v", scopes)
	}

	// Clearing explicit scopes restores unscoped full-access compatibility.
	if err := st.PutAccessTokenScopes(authn.HashToken(scoped), nil); err != nil {
		t.Fatal(err)
	}
	if _, found, err := st.LookupAccessTokenScopes(authn.HashToken(scoped)); err != nil || found {
		t.Fatalf("cleared scopes found=%v err=%v", found, err)
	}

	// Re-registering the same hash without explicit scopes clears stale scopes.
	if err := st.PutAccessTokenScopes(authn.HashToken(scoped), []string{readOnly}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutAccessToken(authn.HashToken(scoped), "b@example.com", expire); err != nil {
		t.Fatal(err)
	}
	if _, found, err := st.LookupAccessTokenScopes(authn.HashToken(scoped)); err != nil || found {
		t.Fatalf("re-registered unscoped token still scoped: found=%v err=%v", found, err)
	}
}

func TestAccessTokenScopesNormalizeWhitespaceAndDuplicates(t *testing.T) {
	st := openTestStore(t)
	expire := time.Now().UTC().Add(time.Hour)
	token := "normalized-token"
	scopeA := "https://www.googleapis.com/auth/devstorage.read_only"
	scopeB := "https://www.googleapis.com/auth/pubsub"
	if err := st.PutAccessTokenWithScopes(authn.HashToken(token), "c@example.com", expire,
		[]string{"  " + scopeA + "  " + scopeB + " ", scopeA}); err != nil {
		t.Fatal(err)
	}
	scopes, found, err := st.LookupAccessTokenScopes(authn.HashToken(token))
	if err != nil || !found {
		t.Fatalf("lookup: scopes=%v found=%v err=%v", scopes, found, err)
	}
	if len(scopes) != 2 || scopes[0] != scopeA || scopes[1] != scopeB {
		t.Fatalf("normalized scopes=%v", scopes)
	}

	if _, _, err := st.LookupAccessTokenScopes(authn.HashToken(token)); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteAccessTokenScopes(authn.HashToken(token)); err != nil {
		t.Fatal(err)
	}
	if _, found, err := st.LookupAccessTokenScopes(authn.HashToken(token)); err != nil || found {
		t.Fatalf("deleted scopes found=%v err=%v", found, err)
	}
}
