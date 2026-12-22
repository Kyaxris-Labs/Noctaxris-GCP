package pubsub_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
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
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/timestamppb"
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

func patchSubscriptionREST(mux *http.ServeMux, subID string) int {
	req := httptest.NewRequest(http.MethodPatch,
		"/v1/projects/"+resourceIAMProject+"/subscriptions/"+subID,
		strings.NewReader(`{"ackDeadlineSeconds":30}`))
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
		wantHTTP(t, pullREST(mux, "missing"), http.StatusNotFound, "REST consume missing subscription")
		wantGRPCCode(t, pullGRPC(svc, "s1"), codes.OK, "gRPC consume s1")
		wantGRPCCode(t, pullGRPC(svc, "s2"), codes.OK, "gRPC consume s2")
		wantGRPCCode(t, pullGRPC(svc, "missing"), codes.NotFound, "gRPC consume missing subscription")
	})

	t.Run("subscription update binding", func(t *testing.T) {
		const updater = "updater@example.com"
		st, mux, svc := openResourceIAM(t, updater)
		mustTopic(t, st, "a")
		mustSubscription(t, st, "s1", "a")
		mustSubscription(t, st, "s2", "a")
		bindRole(t, st, "projects/"+resourceIAMProject+"/subscriptions/s1", "roles/pubsub.editor", updater)

		wantHTTP(t, patchSubscriptionREST(mux, "s1"), http.StatusOK, "REST update s1")
		wantHTTP(t, patchSubscriptionREST(mux, "s2"), http.StatusForbidden, "REST update s2")
		_, err := svc.UpdateSubscription(context.Background(), &pubsubpb.UpdateSubscriptionRequest{
			Subscription: &pubsubpb.Subscription{
				Name:               "projects/" + resourceIAMProject + "/subscriptions/s1",
				AckDeadlineSeconds: 30,
			},
			UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"ack_deadline_seconds"}},
		})
		wantGRPCCode(t, err, codes.OK, "gRPC update s1")
		_, err = svc.UpdateSubscription(context.Background(), &pubsubpb.UpdateSubscriptionRequest{
			Subscription: &pubsubpb.Subscription{
				Name:               "projects/" + resourceIAMProject + "/subscriptions/s2",
				AckDeadlineSeconds: 30,
			},
			UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"ack_deadline_seconds"}},
		})
		wantGRPCCode(t, err, codes.PermissionDenied, "gRPC update s2")
	})

	t.Run("no binding", func(t *testing.T) {
		st, mux, svc := openResourceIAM(t, nobody)
		mustTopic(t, st, "a")

		wantHTTP(t, publishREST(mux, "a"), http.StatusForbidden, "REST publish existing topic")
		wantHTTP(t, publishREST(mux, "missing"), http.StatusForbidden, "REST publish missing topic")
		wantGRPCCode(t, publishGRPC(svc, "a"), codes.PermissionDenied, "gRPC publish existing topic")
		wantGRPCCode(t, publishGRPC(svc, "missing"), codes.PermissionDenied, "gRPC publish missing topic")
		wantHTTP(t, pullREST(mux, "missing"), http.StatusForbidden, "REST consume missing subscription")
		wantGRPCCode(t, pullGRPC(svc, "missing"), codes.PermissionDenied, "gRPC consume missing subscription")
	})
}

func postREST(mux *http.ServeMux, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func wantRESTMessage(t *testing.T, rec *httptest.ResponseRecorder, statusCode int, message, what string) {
	t.Helper()
	if rec.Code != statusCode {
		t.Fatalf("%s: status=%d body=%s want %d", what, rec.Code, rec.Body.String(), statusCode)
	}
	var body struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("%s: decode: %v body=%s", what, err, rec.Body.String())
	}
	if body.Error.Message != message {
		t.Fatalf("%s: message=%q want %q", what, body.Error.Message, message)
	}
}

func wantGRPCMessage(t *testing.T, err error, code codes.Code, message, what string) {
	t.Helper()
	st, ok := status.FromError(err)
	if !ok || st.Code() != code || st.Message() != message {
		t.Fatalf("%s: code=%s msg=%q err=%v want %s %q", what, status.Code(err), status.Convert(err).Message(), err, code, message)
	}
}

// oneShotPullStream feeds a single StreamingPullRequest.
type oneShotPullStream struct {
	grpc.ServerStream
	req  *pubsubpb.StreamingPullRequest
	used bool
}

func (s *oneShotPullStream) Recv() (*pubsubpb.StreamingPullRequest, error) {
	if s.used {
		return nil, io.EOF
	}
	s.used = true
	return s.req, nil
}

func (s *oneShotPullStream) Send(*pubsubpb.StreamingPullResponse) error { return nil }

func (s *oneShotPullStream) SetHeader(metadata.MD) error { return nil }

func (s *oneShotPullStream) SendHeader(metadata.MD) error { return nil }

func (s *oneShotPullStream) SetTrailer(metadata.MD) {}

func (s *oneShotPullStream) Context() context.Context { return context.Background() }

func (s *oneShotPullStream) SendMsg(any) error { return nil }

func (s *oneShotPullStream) RecvMsg(any) error { return io.EOF }

func TestMalformedPublishAndConsumeResourceNames(t *testing.T) {
	const (
		publisher  = "publisher@example.com"
		subscriber = "subscriber@example.com"
	)
	project := "projects/" + resourceIAMProject
	topics := []string{
		"",
		project,
		project + "/",
		project + "/topics",
		project + "/topics/",
		project + "/topics/a/extra",
		project + "/subscriptions/s1",
		"projects//topics/a",
	}
	subs := []string{
		"",
		project,
		project + "/",
		project + "/subscriptions",
		project + "/subscriptions/",
		project + "/subscriptions/s1/extra",
		project + "/topics/a",
		"projects//subscriptions/s1",
	}

	t.Run("topic", func(t *testing.T) {
		st, mux, svc := openResourceIAM(t, publisher)
		bindRole(t, st, project, "roles/pubsub.publisher", publisher)
		base := "/v1/projects/" + resourceIAMProject
		wantRESTMessage(t,
			postREST(mux, base+"/topics/:publish", `{"messages":[{"data":"YQ=="}]}`),
			http.StatusBadRequest, "invalid topic name", "REST publish empty topic id")
		for _, name := range topics {
			_, err := svc.Publish(context.Background(), &pubsubpb.PublishRequest{
				Topic:    name,
				Messages: []*pubsubpb.PubsubMessage{{Data: []byte("a")}},
			})
			wantGRPCMessage(t, err, codes.InvalidArgument, "invalid topic name", "gRPC publish "+fmt.Sprintf("%q", name))
		}
	})

	t.Run("subscription", func(t *testing.T) {
		st, mux, svc := openResourceIAM(t, subscriber)
		bindRole(t, st, project, "roles/pubsub.subscriber", subscriber)
		base := "/v1/projects/" + resourceIAMProject + "/subscriptions/:"
		wantRESTMessage(t, postREST(mux, base+"pull", `{"maxMessages":1}`), http.StatusBadRequest, "invalid subscription name", "REST pull")
		wantRESTMessage(t, postREST(mux, base+"acknowledge", `{"ackIds":["x"]}`), http.StatusBadRequest, "invalid subscription name", "REST acknowledge")
		wantRESTMessage(t, postREST(mux, base+"modifyAckDeadline", `{"ackIds":["x"],"ackDeadlineSeconds":10}`), http.StatusBadRequest, "invalid subscription name", "REST modifyAckDeadline")
		wantRESTMessage(t, postREST(mux, base+"seek", `{"time":"2020-01-01T00:00:00Z"}`), http.StatusBadRequest, "invalid subscription name", "REST seek")

		ctx := context.Background()
		when := timestamppb.Now()
		for _, name := range subs {
			label := fmt.Sprintf("%q", name)
			_, err := svc.Pull(ctx, &pubsubpb.PullRequest{Subscription: name, MaxMessages: 1})
			wantGRPCMessage(t, err, codes.InvalidArgument, "invalid subscription name", "Pull "+label)
			_, err = svc.Acknowledge(ctx, &pubsubpb.AcknowledgeRequest{Subscription: name, AckIds: []string{"x"}})
			wantGRPCMessage(t, err, codes.InvalidArgument, "invalid subscription name", "Acknowledge "+label)
			_, err = svc.ModifyAckDeadline(ctx, &pubsubpb.ModifyAckDeadlineRequest{
				Subscription: name, AckIds: []string{"x"}, AckDeadlineSeconds: 10,
			})
			wantGRPCMessage(t, err, codes.InvalidArgument, "invalid subscription name", "ModifyAckDeadline "+label)
			_, err = svc.Seek(ctx, &pubsubpb.SeekRequest{
				Subscription: name,
				Target:       &pubsubpb.SeekRequest_Time{Time: when},
			})
			wantGRPCMessage(t, err, codes.InvalidArgument, "invalid subscription name", "Seek "+label)
			err = svc.StreamingPull(&oneShotPullStream{req: &pubsubpb.StreamingPullRequest{Subscription: name}})
			wantGRPCMessage(t, err, codes.InvalidArgument, "invalid subscription name", "StreamingPull "+label)
		}
	})
}
