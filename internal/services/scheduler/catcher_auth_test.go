package scheduler_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/jwtutil"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/services/scheduler"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

func TestSchedulerCatcherRecordsOIDCAuthorization(t *testing.T) {
	store.ClearHTTPCatcher()
	t.Cleanup(store.ClearHTTPCatcher)

	mux := mountScheduler(t, nil)
	const project = "noctaxris-gcp-local"
	saEmail := "digest@" + project + ".iam.gserviceaccount.com"
	catcher := "http://127.0.0.1:4588/_noctaxris-gcp/http-catcher/sched-oidc"
	wantAud := "https://digest.example"
	base := "/v1/projects/" + project + "/locations/" + scheduler.DefaultLocation + "/jobs"

	oidcBody := `{"schedule":"0 9 * * 1","httpTarget":{"uri":"` + catcher + `","httpMethod":"POST","oidcToken":{"serviceAccountEmail":"` + saEmail + `","audience":"` + wantAud + `"},"body":"e30="}}`
	req := httptest.NewRequest(http.MethodPost, base+"?jobId=oidc-catch", bytes.NewReader([]byte(oidcBody)))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create oidc job status=%d body=%s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodPost, base+"/oidc-catch:run", bytes.NewReader([]byte("{}")))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("oidc :run status=%d body=%s", rec.Code, rec.Body.String())
	}

	oauthBody := `{"schedule":"0 9 * * 1","httpTarget":{"uri":"` + catcher + `","httpMethod":"POST","oauthToken":{"serviceAccountEmail":"` + saEmail + `"},"body":"e30="}}`
	req = httptest.NewRequest(http.MethodPost, base+"?jobId=oauth-catch", bytes.NewReader([]byte(oauthBody)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create oauth job status=%d body=%s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodPost, base+"/oauth-catch:run", bytes.NewReader([]byte("{}")))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("oauth :run status=%d body=%s", rec.Code, rec.Body.String())
	}

	got := store.ListHTTPCatcherDeliveries()
	if len(got) != 2 {
		t.Fatalf("deliveries = %#v", got)
	}
	if got[0].Body != "{}" || got[1].Body != "{}" {
		t.Fatalf("bodies = %#v", got)
	}

	oidcAuth := got[0].Authorization
	oauthAuth := got[1].Authorization
	if !strings.HasPrefix(oidcAuth, "Bearer ") || !strings.HasPrefix(oauthAuth, "Bearer ") {
		t.Fatalf("oidc auth=%q oauth auth=%q", oidcAuth, oauthAuth)
	}
	oidcTok := strings.TrimPrefix(oidcAuth, "Bearer ")
	oauthTok := strings.TrimPrefix(oauthAuth, "Bearer ")
	if oidcTok == oauthTok {
		t.Fatal("oidc catcher token matched the oauth access token")
	}
	if strings.HasPrefix(oidcTok, "ngsa_") || strings.Count(oidcTok, ".") != 2 {
		t.Fatalf("oidc token = %q, want RS256 JWT", oidcTok)
	}
	if !strings.HasPrefix(oauthTok, "ngsa_") || strings.Contains(oauthTok, ".") {
		t.Fatalf("oauth token = %q, want lab access token", oauthTok)
	}

	parts := strings.Split(oidcTok, ".")
	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var header map[string]any
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		t.Fatal(err)
	}
	if header["alg"] != "RS256" {
		t.Fatalf("alg=%v want RS256", header["alg"])
	}
	jwks, err := jwtutil.MarshalLabOIDCJWKS()
	if err != nil {
		t.Fatal(err)
	}
	claims, err := jwtutil.VerifyCompactRS256(oidcTok, jwks)
	if err != nil {
		t.Fatal(err)
	}
	if claims["aud"] != wantAud || claims["email"] != saEmail {
		t.Fatalf("claims=%#v want aud=%q email=%q", claims, wantAud, saEmail)
	}
}
