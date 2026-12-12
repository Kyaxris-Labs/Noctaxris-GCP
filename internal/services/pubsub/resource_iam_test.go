package pubsub_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"cloud.google.com/go/pubsub/v2/apiv1/pubsubpb"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/services/pubsub"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const resourceIAMProject = "p"

func openResourceIAM(t *testing.T, email string) (*store.Store, *http.ServeMux, *pubsub.Service) {
	t.Helper()
	dir := t.TempDir()
	key, err := store.LoadOrCreateMasterKey(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "data"), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.EnsureRoot(resourceIAMProject, "root@"+resourceIAMProject+".iam.gserviceaccount.com"); err != nil {
		t.Fatal(err)
	}
	principal := authn.Principal{Email: email, IsRoot: false}
	mux := http.NewServeMux()
	svc := &pubsub.Service{
		Store: st,
		Authz: &authz.Evaluator{Policies: st},
		Principal: func(context.Context) (authn.Principal, error) {
			return principal, nil
		},
	}
	svc.RegisterREST(mux, func(*http.Request) (authn.Principal, bool) {
		return principal, true
	})
	return st, mux, svc
}

func bindRole(t *testing.T, st *store.Store, resource, role, email string) {
	t.Helper()
	if err := st.PutIAMPolicyJSON(resource, authz.Policy{
		Bindings: []authz.Binding{{
			Role:    role,
			Members: []string{"serviceAccount:" + email},
		}},
	}); err != nil {
		t.Fatal(err)
	}
}

func mustTopic(t *testing.T, st *store.Store, id string) {
	t.Helper()
	name := "projects/" + resourceIAMProject + "/topics/" + id
	if _, ok, err := st.CreateTopic(name, resourceIAMProject); err != nil || !ok {
		t.Fatalf("create topic %s: ok=%v err=%v", name, ok, err)
	}
}

func mustSubscription(t *testing.T, st *store.Store, id, topicID string) {
	t.Helper()
	name := "projects/" + resourceIAMProject + "/subscriptions/" + id
	topic := "projects/" + resourceIAMProject + "/topics/" + topicID
	if _, ok, err := st.CreateSubscription(name, topic, resourceIAMProject, 10); err != nil || !ok {
		t.Fatalf("create subscription %s: ok=%v err=%v", name, ok, err)
	}
}

func publishREST(mux *http.ServeMux, topicID string) int {
	req := httptest.NewRequest(http.MethodPost,
		"/v1/projects/"+resourceIAMProject+"/topics/"+topicID+":publish",
		strings.NewReader(`{"messages":[{"data":"YQ=="}]}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec.Code
}

func pullREST(mux *http.ServeMux, subID string) int {
	req := httptest.NewRequest(http.MethodPost,
		"/v1/projects/"+resourceIAMProject+"/subscriptions/"+subID+":pull",
		strings.NewReader(`{"maxMessages":1}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec.Code
}

func publishGRPC(svc *pubsub.Service, topicID string) error {
	_, err := svc.Publish(context.Background(), &pubsubpb.PublishRequest{
		Topic:    "projects/" + resourceIAMProject + "/topics/" + topicID,
		Messages: []*pubsubpb.PubsubMessage{{Data: []byte("a")}},
	})
	return err
}

func pullGRPC(svc *pubsub.Service, subID string) error {
	_, err := svc.Pull(context.Background(), &pubsubpb.PullRequest{
		Subscription: "projects/" + resourceIAMProject + "/subscriptions/" + subID,
		MaxMessages:  1,
	})
	return err
}

func wantHTTP(t *testing.T, got, want int, what string) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: status=%d want %d", what, got, want)
	}
}

func wantGRPCCode(t *testing.T, err error, code codes.Code, what string) {
	t.Helper()
	if status.Code(err) != code {
		t.Fatalf("%s: code=%s err=%v want %s", what, status.Code(err), err, code)
	}
}

func TestPublishAndConsumeResourceIAM(t *testing.T) {
	const (
		publisher  = "publisher@example.com"
		subscriber = "subscriber@example.com"
		nobody     = "nobody@example.com"
	)

	t.Run("topic binding", func(t *testing.T) {
		st, mux, svc := openResourceIAM(t, publisher)
		mustTopic(t, st, "a")
		mustTopic(t, st, "b")
		bindRole(t, st, "projects/"+resourceIAMProject+"/topics/a", "roles/pubsub.publisher", publisher)

		wantHTTP(t, publishREST(mux, "a"), http.StatusOK, "REST publish topic a")
		wantHTTP(t, publishREST(mux, "b"), http.StatusForbidden, "REST publish topic b")
		wantGRPCCode(t, publishGRPC(svc, "a"), codes.OK, "gRPC publish topic a")
		wantGRPCCode(t, publishGRPC(svc, "b"), codes.PermissionDenied, "gRPC publish topic b")
	})

	t.Run("project publisher", func(t *testing.T) {
		st, mux, svc := openResourceIAM(t, publisher)
		mustTopic(t, st, "a")
		mustTopic(t, st, "b")
		bindRole(t, st, "projects/"+resourceIAMProject, "roles/pubsub.publisher", publisher)

		wantHTTP(t, publishREST(mux, "a"), http.StatusOK, "REST publish topic a")
		wantHTTP(t, publishREST(mux, "b"), http.StatusOK, "REST publish topic b")
		wantHTTP(t, publishREST(mux, "missing"), http.StatusNotFound, "REST publish missing topic")
		wantGRPCCode(t, publishGRPC(svc, "a"), codes.OK, "gRPC publish topic a")
		wantGRPCCode(t, publishGRPC(svc, "b"), codes.OK, "gRPC publish topic b")
		wantGRPCCode(t, publishGRPC(svc, "missing"), codes.NotFound, "gRPC publish missing topic")
	})

	t.Run("subscription binding", func(t *testing.T) {
		st, mux, svc := openResourceIAM(t, subscriber)
		mustTopic(t, st, "a")
		mustSubscription(t, st, "s1", "a")
		mustSubscription(t, st, "s2", "a")
		bindRole(t, st, "projects/"+resourceIAMProject+"/subscriptions/s1", "roles/pubsub.subscriber", subscriber)

		wantHTTP(t, pullREST(mux, "s1"), http.StatusOK, "REST consume s1")
		wantHTTP(t, pullREST(mux, "s2"), http.StatusForbidden, "REST consume s2")
		wantGRPCCode(t, pullGRPC(svc, "s1"), codes.OK, "gRPC consume s1")
		wantGRPCCode(t, pullGRPC(svc, "s2"), codes.PermissionDenied, "gRPC consume s2")
	})

	t.Run("project subscriber", func(t *testing.T) {
		st, mux, svc := openResourceIAM(t, subscriber)
		mustTopic(t, st, "a")
		mustSubscription(t, st, "s1", "a")
		mustSubscription(t, st, "s2", "a")
		bindRole(t, st, "projects/"+resourceIAMProject, "roles/pubsub.subscriber", subscriber)

		wantHTTP(t, pullREST(mux, "s1"), http.StatusOK, "REST consume s1")
		wantHTTP(t, pullREST(mux, "s2"), http.StatusOK, "REST consume s2")
		wantGRPCCode(t, pullGRPC(svc, "s1"), codes.OK, "gRPC consume s1")
		wantGRPCCode(t, pullGRPC(svc, "s2"), codes.OK, "gRPC consume s2")
	})

	t.Run("no binding", func(t *testing.T) {
		st, mux, svc := openResourceIAM(t, nobody)
		mustTopic(t, st, "a")

		wantHTTP(t, publishREST(mux, "a"), http.StatusForbidden, "REST publish existing topic")
		wantHTTP(t, publishREST(mux, "missing"), http.StatusForbidden, "REST publish missing topic")
		wantGRPCCode(t, publishGRPC(svc, "a"), codes.PermissionDenied, "gRPC publish existing topic")
		wantGRPCCode(t, publishGRPC(svc, "missing"), codes.PermissionDenied, "gRPC publish missing topic")
	})
}
