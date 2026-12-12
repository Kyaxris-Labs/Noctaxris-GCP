package scheduler_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/services/scheduler"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

func TestSchedulerPubsubTargetRequiresTopicsPublish(t *testing.T) {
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
	sched := "sched@" + project + ".iam.gserviceaccount.com"
	if err := st.EnsureRoot(project, root); err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureServiceAccount(project, sched, "scheduler"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateCustomRole(project, "schedOnly", "Scheduler", "", "GA", []string{
		"cloudscheduler.jobs.create", "cloudscheduler.jobs.run",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutIAMPolicyJSON("projects/"+project, authz.Policy{
		Bindings: []authz.Binding{{
			Role:    "projects/" + project + "/roles/schedOnly",
			Members: []string{"serviceAccount:" + sched},
		}},
		Etag: "ACAB",
	}); err != nil {
		t.Fatal(err)
	}

	topic := "projects/" + project + "/topics/sensitive"
	if _, ok, err := st.CreateTopic(topic, project); err != nil || !ok {
		t.Fatalf("topic: ok=%v err=%v", ok, err)
	}

	tok := "sched-token"
	if err := st.PutAccessToken(authn.HashToken(tok), sched, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	auth := &authn.Authenticator{RootServiceAccount: root, RootAccessToken: "root-tok", Tokens: st}
	mux := http.NewServeMux()
	svc := &scheduler.Service{Store: st, Authz: &authz.Evaluator{Policies: st, Roles: st}}
	svc.Mount(mux, func(r *http.Request) (authn.Principal, bool) {
		p, err := auth.AuthenticateRequest(r)
		return p, err == nil
	})

	body := `{"schedule":"* * * * *","pubsubTarget":{"topicName":"` + topic + `","data":"aGk="}}`
	base := "/v1/projects/" + project + "/locations/" + scheduler.DefaultLocation + "/jobs"
	req := httptest.NewRequest(http.MethodPost, base+"?jobId=no-publish", bytes.NewReader([]byte(body)))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("scheduler without topics.publish status=%d body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, base+"?jobId=root-ok", bytes.NewReader([]byte(body)))
	req.Header.Set("Authorization", "Bearer root-tok")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("root create status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestSchedulerPubsubTargetPublishOnTopicResource(t *testing.T) {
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
	sched := "sched@" + project + ".iam.gserviceaccount.com"
	if err := st.EnsureRoot(project, root); err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureServiceAccount(project, sched, "scheduler"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateCustomRole(project, "schedOnly", "Scheduler", "", "GA", []string{
		"cloudscheduler.jobs.create", "cloudscheduler.jobs.run",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutIAMPolicyJSON("projects/"+project, authz.Policy{
		Bindings: []authz.Binding{{
			Role:    "projects/" + project + "/roles/schedOnly",
			Members: []string{"serviceAccount:" + sched},
		}},
		Etag: "ACAB",
	}); err != nil {
		t.Fatal(err)
	}

	topicA := "projects/" + project + "/topics/allowed"
	topicB := "projects/" + project + "/topics/other"
	for _, topic := range []string{topicA, topicB} {
		if _, ok, err := st.CreateTopic(topic, project); err != nil || !ok {
			t.Fatalf("topic %s: ok=%v err=%v", topic, ok, err)
		}
	}
	if err := st.PutIAMPolicyJSON(topicA, authz.Policy{
		Bindings: []authz.Binding{{
			Role:    "roles/pubsub.publisher",
			Members: []string{"serviceAccount:" + sched},
		}},
		Etag: "ACAB",
	}); err != nil {
		t.Fatal(err)
	}

	tok := "sched-token"
	if err := st.PutAccessToken(authn.HashToken(tok), sched, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	auth := &authn.Authenticator{RootServiceAccount: root, RootAccessToken: "root-tok", Tokens: st}
	mux := http.NewServeMux()
	svc := &scheduler.Service{Store: st, Authz: &authz.Evaluator{Policies: st, Roles: st}}
	svc.Mount(mux, func(r *http.Request) (authn.Principal, bool) {
		p, err := auth.AuthenticateRequest(r)
		return p, err == nil
	})

	base := "/v1/projects/" + project + "/locations/" + scheduler.DefaultLocation + "/jobs"
	jobBody := func(topic string) string {
		return `{"schedule":"0 9 * * 1","pubsubTarget":{"topicName":"` + topic + `","data":"aGk="}}`
	}

	rec := postScheduler(t, mux, base+"?jobId=on-topic", tok, jobBody(topicA))
	if rec.Code != http.StatusOK {
		t.Fatalf("topic publisher create status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = postScheduler(t, mux, base+"/on-topic:run", tok, "{}")
	if rec.Code != http.StatusOK {
		t.Fatalf("topic publisher run status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = postScheduler(t, mux, base+"?jobId=other-topic", tok, jobBody(topicB))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("other topic status=%d body=%s", rec.Code, rec.Body.String())
	}

	if err := st.PutIAMPolicyJSON("projects/"+project, authz.Policy{
		Bindings: []authz.Binding{
			{
				Role:    "projects/" + project + "/roles/schedOnly",
				Members: []string{"serviceAccount:" + sched},
			},
			{
				Role:    "roles/pubsub.publisher",
				Members: []string{"serviceAccount:" + sched},
			},
		},
		Etag: "ACAB",
	}); err != nil {
		t.Fatal(err)
	}
	rec = postScheduler(t, mux, base+"?jobId=project-publisher", tok, jobBody(topicB))
	if rec.Code != http.StatusOK {
		t.Fatalf("project publisher create status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestSchedulerPubsubTargetRejectsMalformedTopicName(t *testing.T) {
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
	sched := "sched@" + project + ".iam.gserviceaccount.com"
	if err := st.EnsureRoot(project, root); err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureServiceAccount(project, sched, "scheduler"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateCustomRole(project, "schedPub", "Scheduler", "", "GA", []string{
		"cloudscheduler.jobs.create", "cloudscheduler.jobs.update", "cloudscheduler.jobs.run", "cloudscheduler.jobs.get",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutIAMPolicyJSON("projects/"+project, authz.Policy{
		Bindings: []authz.Binding{
			{
				Role:    "projects/" + project + "/roles/schedPub",
				Members: []string{"serviceAccount:" + sched},
			},
			{
				Role:    "roles/pubsub.publisher",
				Members: []string{"serviceAccount:" + sched},
			},
		},
		Etag: "ACAB",
	}); err != nil {
		t.Fatal(err)
	}

	topic := "projects/" + project + "/topics/allowed"
	if _, ok, err := st.CreateTopic(topic, project); err != nil || !ok {
		t.Fatalf("topic: ok=%v err=%v", ok, err)
	}
	tok := "sched-token"
	if err := st.PutAccessToken(authn.HashToken(tok), sched, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	auth := &authn.Authenticator{RootServiceAccount: root, RootAccessToken: "root-tok", Tokens: st}
	mux := http.NewServeMux()
	svc := &scheduler.Service{Store: st, Authz: &authz.Evaluator{Policies: st, Roles: st}}
	svc.Mount(mux, func(r *http.Request) (authn.Principal, bool) {
		p, err := auth.AuthenticateRequest(r)
		return p, err == nil
	})

	base := "/v1/projects/" + project + "/locations/" + scheduler.DefaultLocation + "/jobs"
	jobBody := func(name string) string {
		return `{"schedule":"0 9 * * 1","pubsubTarget":{"topicName":"` + name + `","data":"aGk="}}`
	}
	rec := postScheduler(t, mux, base+"?jobId=exact", tok, jobBody(topic))
	if rec.Code != http.StatusOK {
		t.Fatalf("exact topic create status=%d body=%s", rec.Code, rec.Body.String())
	}

	bad := []string{
		"projects/" + project,
		"projects/" + project + "/topics",
		"projects/" + project + "/subscriptions/sensitive",
		"projects/" + project + "/topics/allowed/extra",
	}
	for i, name := range bad {
		rec = postScheduler(t, mux, base+"?jobId="+fmt.Sprintf("bad-%d", i), tok, jobBody(name))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid pubsubTarget.topicName") {
			t.Fatalf("create %q status=%d body=%s", name, rec.Code, rec.Body.String())
		}
		req := httptest.NewRequest(http.MethodPatch, base+"/exact", bytes.NewReader([]byte(jobBody(name))))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec = httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid pubsubTarget.topicName") {
			t.Fatalf("update %q status=%d body=%s", name, rec.Code, rec.Body.String())
		}
	}

	req := httptest.NewRequest(http.MethodGet, base+"/exact", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("get status=%d body=%s", rec.Code, rec.Body.String())
	}
	var job map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &job); err != nil {
		t.Fatal(err)
	}
	pt, _ := job["pubsubTarget"].(map[string]any)
	if pt["topicName"] != topic {
		t.Fatalf("topicName after rejected updates = %#v", pt["topicName"])
	}

	badRun := "projects/" + project + "/topics"
	created, err := st.CreateSchedulerJob(store.SchedulerJob{
		Name:             "projects/" + project + "/locations/" + scheduler.DefaultLocation + "/jobs/bad-run",
		ProjectID:        project,
		Location:         scheduler.DefaultLocation,
		JobID:            "bad-run",
		Schedule:         "0 9 * * 1",
		PubsubTargetJSON: `{"topicName":"` + badRun + `","data":"aGk="}`,
	})
	if err != nil || !created {
		t.Fatalf("seed malformed job created=%v err=%v", created, err)
	}
	rec = postScheduler(t, mux, base+"/bad-run:run", tok, "{}")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid pubsubTarget.topicName") {
		t.Fatalf("run malformed status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func postScheduler(t *testing.T, mux http.Handler, url, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, url, bytes.NewReader([]byte(body)))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}
