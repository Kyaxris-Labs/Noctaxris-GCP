package scheduler_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/jwtutil"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/services/scheduler"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

func TestSchedulerCatcherRecordsOIDCAuthorization(t *testing.T) {
	store.ClearHTTPCatcher()
	t.Cleanup(store.ClearHTTPCatcher)

	var outbound int
	mux, st := mountSchedulerClient(t, nil, catcherProbeClient(&outbound))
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
	if outbound != 0 {
		t.Fatalf("catcher fire made %d outbound requests", outbound)
	}
	if _, ok, err := st.LookupAccessToken(authn.HashToken(oidcTok), time.Now().UTC()); err != nil || ok {
		t.Fatalf("oidc token stored as access token ok=%v err=%v", ok, err)
	}
	email, ok, err := st.LookupAccessToken(authn.HashToken(oauthTok), time.Now().UTC())
	if err != nil || !ok || email != saEmail {
		t.Fatalf("oauth access token lookup ok=%v email=%q err=%v", ok, email, err)
	}
}

func catcherProbeClient(hits *int) *http.Client {
	return &http.Client{Transport: handlerRoundTrip{h: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*hits++
		w.WriteHeader(http.StatusOK)
	})}}
}

func TestSchedulerCatcherOIDCAudienceDefaultsToTarget(t *testing.T) {
	store.ClearHTTPCatcher()
	t.Cleanup(store.ClearHTTPCatcher)

	var outbound int
	mux, st := mountSchedulerClient(t, nil, catcherProbeClient(&outbound))
	const project = "noctaxris-gcp-local"
	saEmail := "digest@" + project + ".iam.gserviceaccount.com"
	catcher := "http://127.0.0.1:4588/_noctaxris-gcp/http-catcher/sched-default-aud"
	base := "/v1/projects/" + project + "/locations/" + scheduler.DefaultLocation + "/jobs"
	body := `{"schedule":"0 9 * * 1","httpTarget":{"uri":"` + catcher + `","httpMethod":"POST","oidcToken":{"serviceAccountEmail":"` + saEmail + `"},"body":"e30="}}`
	req := httptest.NewRequest(http.MethodPost, base+"?jobId=default-aud", bytes.NewReader([]byte(body)))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create status=%d body=%s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodPost, base+"/default-aud:run", bytes.NewReader([]byte("{}")))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("run status=%d body=%s", rec.Code, rec.Body.String())
	}
	if outbound != 0 {
		t.Fatalf("catcher fire made %d outbound requests", outbound)
	}
	got := store.ListHTTPCatcherDeliveries()
	if len(got) != 1 || got[0].Body != "{}" || !strings.HasPrefix(got[0].Authorization, "Bearer ") {
		t.Fatalf("deliveries = %#v", got)
	}
	token := strings.TrimPrefix(got[0].Authorization, "Bearer ")
	if strings.HasPrefix(token, "ngsa_") || strings.Count(token, ".") != 2 {
		t.Fatalf("token = %q, want RS256 lab OIDC", token)
	}
	jwks, err := jwtutil.MarshalLabOIDCJWKS()
	if err != nil {
		t.Fatal(err)
	}
	claims, err := jwtutil.VerifyCompactRS256(token, jwks)
	if err != nil {
		t.Fatal(err)
	}
	if claims["aud"] != catcher || claims["email"] != saEmail {
		t.Fatalf("claims=%#v want aud=%q", claims, catcher)
	}
	if _, ok, err := st.LookupAccessToken(authn.HashToken(token), time.Now().UTC()); err != nil || ok {
		t.Fatalf("default-audience oidc stored as access token ok=%v err=%v", ok, err)
	}
}

func TestSchedulerRejectsBothHTTPAuthTokens(t *testing.T) {
	store.ClearHTTPCatcher()
	t.Cleanup(store.ClearHTTPCatcher)

	mux := mountScheduler(t, nil)
	const project = "noctaxris-gcp-local"
	saEmail := "digest@" + project + ".iam.gserviceaccount.com"
	catcher := "http://127.0.0.1:4588/_noctaxris-gcp/http-catcher/both-tokens"
	base := "/v1/projects/" + project + "/locations/" + scheduler.DefaultLocation + "/jobs"
	both := `{"schedule":"0 9 * * 1","httpTarget":{"uri":"` + catcher + `","httpMethod":"POST","oidcToken":{"serviceAccountEmail":"` + saEmail + `","audience":"https://aud.example"},"oauthToken":{"serviceAccountEmail":"` + saEmail + `"},"body":"e30="}}`

	req := httptest.NewRequest(http.MethodPost, base+"?jobId=both", bytes.NewReader([]byte(both)))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "mutually exclusive") {
		t.Fatalf("create both status=%d body=%s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, base+"/both", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("both-token job stored status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := store.ListHTTPCatcherDeliveries(); len(got) != 0 {
		t.Fatalf("create minted deliveries = %#v", got)
	}

	one := `{"schedule":"0 9 * * 1","httpTarget":{"uri":"` + catcher + `","httpMethod":"POST","oidcToken":{"serviceAccountEmail":"` + saEmail + `","audience":"https://aud.example"},"body":"e30="}}`
	req = httptest.NewRequest(http.MethodPost, base+"?jobId=one", bytes.NewReader([]byte(one)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create one status=%d body=%s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodPatch, base+"/one", bytes.NewReader([]byte(both)))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "mutually exclusive") {
		t.Fatalf("update both status=%d body=%s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, base+"/one", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "oauthToken") || !strings.Contains(rec.Body.String(), "oidcToken") {
		t.Fatalf("job after rejected update status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := store.ListHTTPCatcherDeliveries(); len(got) != 0 {
		t.Fatalf("update minted deliveries = %#v", got)
	}
}

func TestSchedulerRunRejectsStoredBothHTTPAuthTokens(t *testing.T) {
	store.ClearHTTPCatcher()
	t.Cleanup(store.ClearHTTPCatcher)

	mux, st := mountSchedulerClient(t, nil, nil)
	const project = "noctaxris-gcp-local"
	saEmail := "digest@" + project + ".iam.gserviceaccount.com"
	catcher := "http://127.0.0.1:4588/_noctaxris-gcp/http-catcher/stored-both"
	httpJSON := `{"uri":"` + catcher + `","httpMethod":"POST","oidcToken":{"serviceAccountEmail":"` + saEmail + `"},"oauthToken":{"serviceAccountEmail":"` + saEmail + `"},"body":"e30="}`
	created, err := st.CreateSchedulerJob(store.SchedulerJob{
		Name:           "projects/" + project + "/locations/" + scheduler.DefaultLocation + "/jobs/stored-both",
		ProjectID:      project,
		Location:       scheduler.DefaultLocation,
		JobID:          "stored-both",
		Schedule:       "0 9 * * 1",
		HTTPTargetJSON: httpJSON,
	})
	if err != nil || !created {
		t.Fatalf("seed created=%v err=%v", created, err)
	}
	base := "/v1/projects/" + project + "/locations/" + scheduler.DefaultLocation + "/jobs"
	req := httptest.NewRequest(http.MethodPost, base+"/stored-both:run", bytes.NewReader([]byte("{}")))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "mutually exclusive") {
		t.Fatalf("run status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := store.ListHTTPCatcherDeliveries(); len(got) != 0 {
		t.Fatalf("stored both minted %#v", got)
	}
}

func TestSchedulerMintedAuthorizationOverridesCallerHeader(t *testing.T) {
	const project = "noctaxris-gcp-local"
	saEmail := "digest@" + project + ".iam.gserviceaccount.com"
	targetURL := "http://127.0.0.1:4588/v1/lab-header-sink"
	var (
		mu       sync.Mutex
		gotAuth  string
		gotExtra string
		hits     int
	)
	mux, _ := mountSchedulerClient(t, nil, &http.Client{Transport: handlerRoundTrip{h: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		gotAuth = r.Header.Get("Authorization")
		gotExtra = r.Header.Get("X-Job")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})}})
	base := "/v1/projects/" + project + "/locations/" + scheduler.DefaultLocation + "/jobs"
	body := `{"schedule":"0 9 * * 1","httpTarget":{"uri":"` + targetURL + `","httpMethod":"POST","headers":{"Authorization":"Bearer caller-supplied","X-Job":"kept"},"oidcToken":{"serviceAccountEmail":"` + saEmail + `","audience":"https://header-aud.example"},"body":"e30="}}`
	req := httptest.NewRequest(http.MethodPost, base+"?jobId=header-override", bytes.NewReader([]byte(body)))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create status=%d body=%s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodPost, base+"/header-override:run", bytes.NewReader([]byte("{}")))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("run status=%d body=%s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	authzHeader, extra, n := gotAuth, gotExtra, hits
	mu.Unlock()
	if n != 1 {
		t.Fatalf("outbound hits = %d", n)
	}
	if extra != "kept" {
		t.Fatalf("X-Job = %q", extra)
	}
	if !strings.HasPrefix(authzHeader, "Bearer ") || strings.Contains(authzHeader, "caller-supplied") {
		t.Fatalf("authorization = %q", authzHeader)
	}
	token := strings.TrimPrefix(authzHeader, "Bearer ")
	if strings.Count(token, ".") != 2 {
		t.Fatalf("token = %q, want minted RS256", token)
	}
	jwks, err := jwtutil.MarshalLabOIDCJWKS()
	if err != nil {
		t.Fatal(err)
	}
	claims, err := jwtutil.VerifyCompactRS256(token, jwks)
	if err != nil {
		t.Fatal(err)
	}
	if claims["aud"] != "https://header-aud.example" || claims["email"] != saEmail {
		t.Fatalf("claims=%#v", claims)
	}
}

func TestSchedulerRunChecksActAsBeforeCatcherFire(t *testing.T) {
	store.ClearHTTPCatcher()
	t.Cleanup(store.ClearHTTPCatcher)

	dir := t.TempDir()
	key, err := store.LoadOrCreateMasterKey(filepath.Join(dir, "secrets", "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "data"), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	const project = "noctaxris-gcp-local"
	root := "root@" + project + ".iam.gserviceaccount.com"
	runner := "runner@" + project + ".iam.gserviceaccount.com"
	targetSA := "target@" + project + ".iam.gserviceaccount.com"
	if err := st.EnsureRoot(project, root); err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureServiceAccount(project, runner, "runner"); err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureServiceAccount(project, targetSA, "target"); err != nil {
		t.Fatal(err)
	}
	if err := st.PutIAMPolicyJSON("projects/"+project, authz.Policy{
		Bindings: []authz.Binding{{
			Role:    "roles/cloudscheduler.jobRunner",
			Members: []string{"serviceAccount:" + runner},
		}},
		Etag: "ACAB",
	}); err != nil {
		t.Fatal(err)
	}
	tok := "runner-token"
	if err := st.PutAccessToken(authn.HashToken(tok), runner, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	var outbound int
	auth := &authn.Authenticator{RootServiceAccount: root, RootAccessToken: "root-tok", Tokens: st}
	mux := http.NewServeMux()
	svc := &scheduler.Service{
		Store:      st,
		Authz:      &authz.Evaluator{Policies: st},
		HTTPClient: catcherProbeClient(&outbound),
	}
	svc.Mount(mux, func(r *http.Request) (authn.Principal, bool) {
		p, err := auth.AuthenticateRequest(r)
		return p, err == nil
	})

	catcher := "http://127.0.0.1:4588/_noctaxris-gcp/http-catcher/actas-before-fire"
	base := "/v1/projects/" + project + "/locations/" + scheduler.DefaultLocation + "/jobs"
	plain := `{"schedule":"0 9 * * 1","httpTarget":{"uri":"` + catcher + `","httpMethod":"POST","body":"e30="}}`
	oidcBody := `{"schedule":"0 9 * * 1","httpTarget":{"uri":"` + catcher + `","httpMethod":"POST","oidcToken":{"serviceAccountEmail":"` + targetSA + `","audience":"https://actas.example"},"body":"e30="}}`

	for _, tc := range []struct {
		id, body string
	}{
		{"plain-job", plain},
		{"oidc-job", oidcBody},
	} {
		req := httptest.NewRequest(http.MethodPost, base+"?jobId="+tc.id, bytes.NewReader([]byte(tc.body)))
		req.Header.Set("Authorization", "Bearer root-tok")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("create %s status=%d body=%s", tc.id, rec.Code, rec.Body.String())
		}
	}
	if got := store.ListHTTPCatcherDeliveries(); len(got) != 0 || outbound != 0 {
		t.Fatalf("create fired deliveries=%#v outbound=%d", got, outbound)
	}

	req := httptest.NewRequest(http.MethodPost, base+"/plain-job:run", bytes.NewReader([]byte("{}")))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("runner plain run status=%d body=%s", rec.Code, rec.Body.String())
	}
	got := store.ListHTTPCatcherDeliveries()
	if len(got) != 1 || got[0].Body != "{}" || got[0].Authorization != "" || outbound != 0 {
		t.Fatalf("plain run deliveries=%#v outbound=%d", got, outbound)
	}
	store.ClearHTTPCatcher()

	req = httptest.NewRequest(http.MethodPost, base+"/oidc-job:run", bytes.NewReader([]byte("{}")))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("run without actAs status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got = store.ListHTTPCatcherDeliveries(); len(got) != 0 || outbound != 0 {
		t.Fatalf("denied run fired deliveries=%#v outbound=%d", got, outbound)
	}

	req = httptest.NewRequest(http.MethodPost, base+"/oidc-job:run", bytes.NewReader([]byte("{}")))
	req.Header.Set("Authorization", "Bearer root-tok")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("root run status=%d body=%s", rec.Code, rec.Body.String())
	}
	got = store.ListHTTPCatcherDeliveries()
	if len(got) != 1 || got[0].Body != "{}" || !strings.HasPrefix(got[0].Authorization, "Bearer ") || outbound != 0 {
		t.Fatalf("root run deliveries=%#v outbound=%d", got, outbound)
	}
}
