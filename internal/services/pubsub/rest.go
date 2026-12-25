package pubsub

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/gcperrors"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/restlab"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

// HTTPPrincipal extracts the authenticated principal from an HTTP request.
type HTTPPrincipal func(r *http.Request) (authn.Principal, bool)

// RegisterREST mounts Pub/Sub v1 REST routes (Terraform / REST clients).
func (s *Service) RegisterREST(mux *http.ServeMux, principal HTTPPrincipal) {
	h := &restHandler{svc: s, principal: principal}
	mux.HandleFunc("GET /v1/projects/{project}/topics", h.listTopics)
	mux.HandleFunc("PUT /v1/projects/{project}/topics/{topic}", h.createOrReplaceTopic)
	mux.HandleFunc("GET /v1/projects/{project}/topics/{topic}", h.getTopic)
	mux.HandleFunc("PATCH /v1/projects/{project}/topics/{topic}", h.patchTopic)
	mux.HandleFunc("DELETE /v1/projects/{project}/topics/{topic}", h.deleteTopic)
	mux.HandleFunc("POST /v1/projects/{project}/topics/{topic}", h.topicPost)

	mux.HandleFunc("GET /v1/projects/{project}/subscriptions", h.listSubscriptions)
	mux.HandleFunc("PUT /v1/projects/{project}/subscriptions/{subscription}", h.createOrReplaceSubscription)
	mux.HandleFunc("GET /v1/projects/{project}/subscriptions/{subscription}", h.getSubscription)
	mux.HandleFunc("PATCH /v1/projects/{project}/subscriptions/{subscription}", h.patchSubscription)
	mux.HandleFunc("DELETE /v1/projects/{project}/subscriptions/{subscription}", h.deleteSubscription)
	mux.HandleFunc("POST /v1/projects/{project}/subscriptions/{subscription}", h.subscriptionPost)

	mux.HandleFunc("GET /v1/projects/{project}/snapshots", h.listSnapshots)
	mux.HandleFunc("PUT /v1/projects/{project}/snapshots/{snapshot}", h.createSnapshot)
	mux.HandleFunc("GET /v1/projects/{project}/snapshots/{snapshot}", h.getSnapshot)
	mux.HandleFunc("DELETE /v1/projects/{project}/snapshots/{snapshot}", h.deleteSnapshot)
}

type restHandler struct {
	svc       *Service
	principal HTTPPrincipal
}

func (h *restHandler) requireExact(w http.ResponseWriter, r *http.Request, permission, name, collection, invalidMsg string) bool {
	if _, ok := exactPubSubResource(name, collection); !ok {
		gcperrors.InvalidArgument(w, invalidMsg)
		return false
	}
	return h.require(w, r, permission, name)
}

func (h *restHandler) require(w http.ResponseWriter, r *http.Request, permission, resource string) bool {
	if h.principal == nil {
		gcperrors.Unauthenticated(w, "")
		return false
	}
	p, ok := h.principal(r)
	if !ok {
		gcperrors.Unauthenticated(w, "")
		return false
	}
	allowed, err := h.svc.Authz.Evaluate(p.Email, p.IsRoot, permission, resource)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return false
	}
	if !allowed {
		gcperrors.PermissionDenied(w, "")
		return false
	}
	return true
}

func (h *restHandler) requireActAs(w http.ResponseWriter, r *http.Request, _ string, email string) bool {
	email = strings.TrimSpace(email)
	if email == "" {
		return true
	}
	if h.principal == nil {
		gcperrors.Unauthenticated(w, "")
		return false
	}
	p, ok := h.principal(r)
	if !ok {
		gcperrors.Unauthenticated(w, "")
		return false
	}
	return restlab.RequireServiceAccountActAs(w, h.svc.Authz, h.svc.Store, p, email)
}

func (h *restHandler) requireTopicAttach(w http.ResponseWriter, r *http.Request, topic string) bool {
	topicProject := projectFromResource(topic)
	if topicProject == "" {
		gcperrors.InvalidArgument(w, "invalid topic name")
		return false
	}
	return h.require(w, r, "pubsub.topics.attachSubscription", projectResource(topicProject))
}

func (h *restHandler) checkVPCSCPublish(w http.ResponseWriter, r *http.Request, topicProject string) bool {
	if h.svc.Store == nil || h.principal == nil {
		return true
	}
	p, ok := h.principal(r)
	if !ok {
		return true
	}
	return restlab.RequireVPCSCPrincipal(w, h.svc.Store, p, topicProject, "pubsub.googleapis.com")
}

func splitColon(v string) (id, action string) {
	if i := strings.IndexByte(v, ':'); i >= 0 {
		return v[:i], v[i+1:]
	}
	return v, ""
}

func topicName(project, topicID string) string {
	return "projects/" + project + "/topics/" + topicID
}

func subName(project, subID string) string {
	return "projects/" + project + "/subscriptions/" + subID
}

func snapshotName(project, snapshotID string) string {
	return "projects/" + project + "/snapshots/" + snapshotID
}

func (h *restHandler) listTopics(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	if !h.require(w, r, "pubsub.topics.list", projectResource(project)) {
		return
	}
	list, err := h.svc.Store.ListTopics(project)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	topics := make([]map[string]any, 0, len(list))
	for i := range list {
		topics = append(topics, topicJSON(&list[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"topics": topics})
}

func (h *restHandler) createOrReplaceTopic(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	topicID, _ := splitColon(r.PathValue("topic"))
	if !h.require(w, r, "pubsub.topics.create", projectResource(project)) {
		return
	}
	p, ok := h.principal(r)
	if !ok {
		gcperrors.Unauthenticated(w, "")
		return
	}
	if !restlab.RequireProjectAPIGates(w, h.svc.Store, p, project, "pubsub.googleapis.com") {
		return
	}
	var body struct {
		Labels map[string]string `json:"labels"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	name := topicName(project, topicID)
	t, created, err := h.svc.Store.CreateTopicWithLabels(name, project, body.Labels)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !created {
		gcperrors.WriteREST(w, http.StatusConflict, gcperrors.StatusAlreadyExists, "topic already exists")
		return
	}
	writeJSON(w, http.StatusOK, topicJSON(t))
}

func (h *restHandler) getTopic(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	topicID, _ := splitColon(r.PathValue("topic"))
	if !h.require(w, r, "pubsub.topics.get", topicName(project, topicID)) {
		return
	}
	t, ok, err := h.svc.Store.GetTopic(topicName(project, topicID))
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "topic not found")
		return
	}
	writeJSON(w, http.StatusOK, topicJSON(t))
}

func (h *restHandler) patchTopic(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	topicID, _ := splitColon(r.PathValue("topic"))
	if !h.require(w, r, "pubsub.topics.update", projectResource(project)) {
		return
	}
	var body struct {
		Labels map[string]string `json:"labels"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		gcperrors.InvalidArgument(w, "invalid topic patch body")
		return
	}
	t, err := h.svc.Store.UpdateTopicLabels(topicName(project, topicID), body.Labels)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			gcperrors.NotFound(w, "topic not found")
			return
		}
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, topicJSON(t))
}

func (h *restHandler) deleteTopic(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	topicID, _ := splitColon(r.PathValue("topic"))
	if !h.require(w, r, "pubsub.topics.delete", projectResource(project)) {
		return
	}
	ok, err := h.svc.Store.DeleteTopic(topicName(project, topicID))
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "topic not found")
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("{}"))
}

func (h *restHandler) topicPost(w http.ResponseWriter, r *http.Request) {
	topicID, action := splitColon(r.PathValue("topic"))
	switch action {
	case "publish":
		h.publish(w, r)
	case "testIamPermissions":
		h.testIamPermissions(w, r, topicName(r.PathValue("project"), topicID))
	default:
		gcperrors.InvalidArgument(w, "unsupported topics custom method")
	}
}

func (h *restHandler) publish(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	topicID, _ := splitColon(r.PathValue("topic"))
	name := topicName(project, topicID)
	if !h.requireExact(w, r, "pubsub.topics.publish", name, "topics", "invalid topic name") {
		return
	}
	if !h.checkVPCSCPublish(w, r, project) {
		return
	}
	if _, ok, err := h.svc.Store.GetTopic(name); err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	} else if !ok {
		gcperrors.NotFound(w, "topic not found")
		return
	}
	var body struct {
		Messages []struct {
			Data       json.RawMessage   `json:"data"`
			Attributes map[string]string `json:"attributes"`
		} `json:"messages"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&body); err != nil {
		gcperrors.InvalidArgument(w, "invalid publish body")
		return
	}
	ids := make([]string, 0, len(body.Messages))
	for _, m := range body.Messages {
		data := decodeRESTPublishData(m.Data)
		id, copies, err := h.svc.Store.PublishFanout(name, data, m.Attributes)
		if err != nil {
			gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
			return
		}
		h.svc.deliverPush(copies)
		ids = append(ids, id)
	}
	writeJSON(w, http.StatusOK, map[string]any{"messageIds": ids})
}

func (h *restHandler) listSubscriptions(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	if !h.require(w, r, "pubsub.subscriptions.list", projectResource(project)) {
		return
	}
	list, err := h.svc.Store.ListSubscriptions(project)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	subs := make([]map[string]any, 0, len(list))
	for i := range list {
		subs = append(subs, subscriptionJSON(&list[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"subscriptions": subs})
}

func (h *restHandler) createOrReplaceSubscription(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	subID, _ := splitColon(r.PathValue("subscription"))
	if !h.require(w, r, "pubsub.subscriptions.create", projectResource(project)) {
		return
	}
	p, ok := h.principal(r)
	if !ok {
		gcperrors.Unauthenticated(w, "")
		return
	}
	if !restlab.RequireProjectAPIGates(w, h.svc.Store, p, project, "pubsub.googleapis.com") {
		return
	}
	var body struct {
		Topic                     string            `json:"topic"`
		AckDeadlineSeconds        int               `json:"ackDeadlineSeconds"`
		PushConfig                *restPushConfig   `json:"pushConfig"`
		Labels                    map[string]string `json:"labels"`
		Filter                    string            `json:"filter"`
		EnableExactlyOnceDelivery bool              `json:"enableExactlyOnceDelivery"`
		DeadLetterPolicy          *struct {
			DeadLetterTopic     string `json:"deadLetterTopic"`
			MaxDeliveryAttempts int    `json:"maxDeliveryAttempts"`
		} `json:"deadLetterPolicy"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		gcperrors.InvalidArgument(w, "invalid subscription body")
		return
	}
	if !h.requireTopicAttach(w, r, body.Topic) {
		return
	}
	push, oidcEmail, oidcAud := parseRESTPushConfig(body.PushConfig)
	if err := validatePushEndpoint(push); err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	if !h.requireActAs(w, r, project, oidcEmail) {
		return
	}
	dlTopic := ""
	maxAttempts := 0
	if body.DeadLetterPolicy != nil {
		dlTopic = body.DeadLetterPolicy.DeadLetterTopic
		maxAttempts = body.DeadLetterPolicy.MaxDeliveryAttempts
	}
	created, ok, err := h.svc.Store.CreateSubscriptionFull(
		subName(project, subID), body.Topic, project, body.AckDeadlineSeconds, push, body.Labels, body.Filter,
		dlTopic, maxAttempts, body.EnableExactlyOnceDelivery, oidcEmail, oidcAud,
	)
	if err != nil {
		if strings.Contains(err.Error(), "topic not found") || strings.Contains(err.Error(), "dead letter topic not found") {
			gcperrors.NotFound(w, err.Error())
			return
		}
		if strings.Contains(err.Error(), "invalid filter") || strings.Contains(err.Error(), "maxDeliveryAttempts") {
			gcperrors.InvalidArgument(w, err.Error())
			return
		}
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.WriteREST(w, http.StatusConflict, gcperrors.StatusAlreadyExists, "subscription already exists")
		return
	}
	writeJSON(w, http.StatusOK, subscriptionJSON(created))
}

func (h *restHandler) getSubscription(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	subID, _ := splitColon(r.PathValue("subscription"))
	if !h.require(w, r, "pubsub.subscriptions.get", subName(project, subID)) {
		return
	}
	sub, ok, err := h.svc.Store.GetSubscription(subName(project, subID))
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "subscription not found")
		return
	}
	writeJSON(w, http.StatusOK, subscriptionJSON(sub))
}

func (h *restHandler) patchSubscription(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	subID, _ := splitColon(r.PathValue("subscription"))
	name := subName(project, subID)
	if !h.requireExact(w, r, "pubsub.subscriptions.update", name, "subscriptions", "invalid subscription name") {
		return
	}
	var body struct {
		AckDeadlineSeconds        *int               `json:"ackDeadlineSeconds"`
		PushConfig                *restPushConfig    `json:"pushConfig"`
		Labels                    *map[string]string `json:"labels"`
		Filter                    *string            `json:"filter"`
		EnableExactlyOnceDelivery *bool              `json:"enableExactlyOnceDelivery"`
		DeadLetterPolicy          *struct {
			DeadLetterTopic     string `json:"deadLetterTopic"`
			MaxDeliveryAttempts int    `json:"maxDeliveryAttempts"`
		} `json:"deadLetterPolicy"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		gcperrors.InvalidArgument(w, "invalid subscription patch body")
		return
	}
	var push *string
	var oidc *store.PubSubOIDCToken
	if body.PushConfig != nil {
		ep, email, aud := parseRESTPushConfig(body.PushConfig)
		if err := validatePushEndpoint(ep); err != nil {
			gcperrors.InvalidArgument(w, err.Error())
			return
		}
		if !h.requireActAs(w, r, project, email) {
			return
		}
		push = &ep
		oidc = &store.PubSubOIDCToken{ServiceAccountEmail: email, Audience: aud}
	}
	var deadLetter *store.PubSubDeadLetterPolicy
	if body.DeadLetterPolicy != nil {
		deadLetter = &store.PubSubDeadLetterPolicy{
			DeadLetterTopic:     body.DeadLetterPolicy.DeadLetterTopic,
			MaxDeliveryAttempts: body.DeadLetterPolicy.MaxDeliveryAttempts,
		}
	}
	updated, err := h.svc.Store.UpdateSubscription(name, body.AckDeadlineSeconds, push, body.Labels, body.Filter, deadLetter, body.EnableExactlyOnceDelivery, oidc)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			gcperrors.NotFound(w, err.Error())
			return
		}
		if strings.Contains(err.Error(), "invalid filter") || strings.Contains(err.Error(), "maxDeliveryAttempts") {
			gcperrors.InvalidArgument(w, err.Error())
			return
		}
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if push != nil && strings.TrimSpace(*push) != "" {
		h.svc.deliverPushBacklog(name)
	}
	writeJSON(w, http.StatusOK, subscriptionJSON(updated))
}

func (h *restHandler) deleteSubscription(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	subID, _ := splitColon(r.PathValue("subscription"))
	if !h.require(w, r, "pubsub.subscriptions.delete", projectResource(project)) {
		return
	}
	ok, err := h.svc.Store.DeleteSubscription(subName(project, subID))
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "subscription not found")
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("{}"))
}

func (h *restHandler) subscriptionPost(w http.ResponseWriter, r *http.Request) {
	subID, action := splitColon(r.PathValue("subscription"))
	switch action {
	case "pull":
		h.pull(w, r)
	case "acknowledge":
		h.acknowledge(w, r)
	case "modifyAckDeadline":
		h.modifyAckDeadline(w, r)
	case "modifyPushConfig":
		h.modifyPushConfig(w, r)
	case "seek":
		h.seek(w, r)
	case "testIamPermissions":
		h.testIamPermissions(w, r, subName(r.PathValue("project"), subID))
	default:
		gcperrors.InvalidArgument(w, "unsupported subscriptions custom method")
	}
}

func decodeRESTPublishData(raw json.RawMessage) []byte {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		if decoded, err := base64.StdEncoding.DecodeString(text); err == nil {
			return decoded
		}
		// REST also accepts raw UTF-8 in some clients.
		return []byte(text)
	}
	// Some non-Google clients send a JSON object/array as data; normalize it
	// to compact UTF-8 JSON bytes instead of rejecting the request.
	var value any
	if err := json.Unmarshal(raw, &value); err == nil {
		if encoded, err := json.Marshal(value); err == nil {
			return encoded
		}
	}
	return raw
}

func (h *restHandler) testIamPermissions(w http.ResponseWriter, r *http.Request, resource string) {
	if h.principal == nil {
		gcperrors.Unauthenticated(w, "")
		return
	}
	p, ok := h.principal(r)
	if !ok {
		gcperrors.Unauthenticated(w, "")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		gcperrors.InvalidArgument(w, "unable to read body")
		return
	}
	var req struct {
		Permissions []string `json:"permissions"`
	}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			gcperrors.InvalidArgument(w, "invalid testIamPermissions body")
			return
		}
	}
	project := r.PathValue("project")
	granted, err := h.svc.Authz.TestIamPermissionsAny(p.Email, p.IsRoot, []string{resource, projectResource(project)}, req.Permissions)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if granted == nil {
		granted = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"permissions": granted})
}

func (h *restHandler) pull(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	subID, _ := splitColon(r.PathValue("subscription"))
	name := subName(project, subID)
	if !h.requireExact(w, r, "pubsub.subscriptions.consume", name, "subscriptions", "invalid subscription name") {
		return
	}
	var body struct {
		MaxMessages int `json:"maxMessages"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	msgs, err := h.svc.Store.Pull(name, body.MaxMessages)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			gcperrors.NotFound(w, "subscription not found")
			return
		}
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	received := make([]map[string]any, 0, len(msgs))
	for i := range msgs {
		attrs := map[string]string{}
		if msgs[i].AttributesJSON != "" && msgs[i].AttributesJSON != "{}" {
			_ = json.Unmarshal([]byte(msgs[i].AttributesJSON), &attrs)
		}
		received = append(received, map[string]any{
			"ackId": msgs[i].AckID,
			"message": map[string]any{
				"data":        base64.StdEncoding.EncodeToString(msgs[i].Data),
				"messageId":   msgs[i].ID,
				"attributes":  attrs,
				"publishTime": msgs[i].PublishTime,
			},
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"receivedMessages": received})
}

func (h *restHandler) acknowledge(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	subID, _ := splitColon(r.PathValue("subscription"))
	name := subName(project, subID)
	if !h.requireExact(w, r, "pubsub.subscriptions.consume", name, "subscriptions", "invalid subscription name") {
		return
	}
	var body struct {
		AckIds []string `json:"ackIds"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		gcperrors.InvalidArgument(w, "invalid acknowledge body")
		return
	}
	if err := h.svc.Store.Acknowledge(name, body.AckIds); err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("{}"))
}

func (h *restHandler) modifyAckDeadline(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	subID, _ := splitColon(r.PathValue("subscription"))
	name := subName(project, subID)
	if !h.requireExact(w, r, "pubsub.subscriptions.consume", name, "subscriptions", "invalid subscription name") {
		return
	}
	var body struct {
		AckIds             []string `json:"ackIds"`
		AckDeadlineSeconds int      `json:"ackDeadlineSeconds"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		gcperrors.InvalidArgument(w, "invalid modifyAckDeadline body")
		return
	}
	if err := h.svc.Store.ModifyAckDeadline(name, body.AckIds, body.AckDeadlineSeconds); err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("{}"))
}

func (h *restHandler) modifyPushConfig(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	subID, _ := splitColon(r.PathValue("subscription"))
	name := subName(project, subID)
	if !h.requireExact(w, r, "pubsub.subscriptions.update", name, "subscriptions", "invalid subscription name") {
		return
	}
	var body struct {
		PushConfig *restPushConfig `json:"pushConfig"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		gcperrors.InvalidArgument(w, "invalid modifyPushConfig body")
		return
	}
	ep, email, aud := parseRESTPushConfig(body.PushConfig)
	if err := validatePushEndpoint(ep); err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	if !h.requireActAs(w, r, project, email) {
		return
	}
	oidc := &store.PubSubOIDCToken{ServiceAccountEmail: email, Audience: aud}
	updated, err := h.svc.Store.UpdateSubscription(name, nil, &ep, nil, nil, nil, nil, oidc)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			gcperrors.NotFound(w, "subscription not found")
			return
		}
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	h.svc.deliverPushBacklog(name)
	writeJSON(w, http.StatusOK, subscriptionJSON(updated))
}

func (h *restHandler) seek(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	subID, _ := splitColon(r.PathValue("subscription"))
	name := subName(project, subID)
	if !h.requireExact(w, r, "pubsub.subscriptions.consume", name, "subscriptions", "invalid subscription name") {
		return
	}
	var body struct {
		Time     string `json:"time"`
		Snapshot string `json:"snapshot"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		gcperrors.InvalidArgument(w, "invalid seek body")
		return
	}
	if body.Snapshot != "" {
		gcperrors.InvalidArgument(w, "seek to snapshot not supported (snapshot CRUD is metadata-only)")
		return
	}
	if body.Time == "" {
		gcperrors.InvalidArgument(w, "seek time required")
		return
	}
	t, err := time.Parse(time.RFC3339Nano, body.Time)
	if err != nil {
		t, err = time.Parse(time.RFC3339, body.Time)
		if err != nil {
			gcperrors.InvalidArgument(w, "invalid seek time")
			return
		}
	}
	if err := h.svc.Store.SeekToTime(name, t); err != nil {
		if strings.Contains(err.Error(), "not found") {
			gcperrors.NotFound(w, "subscription not found")
			return
		}
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("{}"))
}

func (h *restHandler) listSnapshots(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	if !h.require(w, r, "pubsub.snapshots.list", projectResource(project)) {
		return
	}
	list, err := h.svc.Store.ListSnapshots(project)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	snaps := make([]map[string]any, 0, len(list))
	for i := range list {
		snaps = append(snaps, snapshotJSON(&list[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"snapshots": snaps})
}

func (h *restHandler) createSnapshot(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	snapID, _ := splitColon(r.PathValue("snapshot"))
	if !h.require(w, r, "pubsub.snapshots.create", projectResource(project)) {
		return
	}
	p, ok := h.principal(r)
	if !ok {
		gcperrors.Unauthenticated(w, "")
		return
	}
	if !restlab.RequireProjectAPIGates(w, h.svc.Store, p, project, "pubsub.googleapis.com") {
		return
	}
	var body struct {
		Subscription string            `json:"subscription"`
		Labels       map[string]string `json:"labels"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		gcperrors.InvalidArgument(w, "invalid snapshot body")
		return
	}
	if strings.TrimSpace(body.Subscription) == "" {
		gcperrors.InvalidArgument(w, "subscription required")
		return
	}
	snap, created, err := h.svc.Store.CreateSnapshot(snapshotName(project, snapID), body.Subscription, body.Labels)
	if err != nil {
		if strings.Contains(err.Error(), "subscription not found") {
			gcperrors.NotFound(w, "subscription not found")
			return
		}
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !created {
		gcperrors.WriteREST(w, http.StatusConflict, gcperrors.StatusAlreadyExists, "snapshot already exists")
		return
	}
	writeJSON(w, http.StatusOK, snapshotJSON(snap))
}

func (h *restHandler) getSnapshot(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	snapID, _ := splitColon(r.PathValue("snapshot"))
	if !h.require(w, r, "pubsub.snapshots.get", projectResource(project)) {
		return
	}
	snap, ok, err := h.svc.Store.GetSnapshot(snapshotName(project, snapID))
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "snapshot not found")
		return
	}
	writeJSON(w, http.StatusOK, snapshotJSON(snap))
}

func (h *restHandler) deleteSnapshot(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	snapID, _ := splitColon(r.PathValue("snapshot"))
	if !h.require(w, r, "pubsub.snapshots.delete", projectResource(project)) {
		return
	}
	ok, err := h.svc.Store.DeleteSnapshot(snapshotName(project, snapID))
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "snapshot not found")
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("{}"))
}

func topicJSON(t *store.PubSubTopic) map[string]any {
	labels := t.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	return map[string]any{"name": t.Name, "labels": labels}
}

func snapshotJSON(s *store.PubSubSnapshot) map[string]any {
	labels := s.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	return map[string]any{
		"name":       s.Name,
		"topic":      s.Topic,
		"expireTime": s.ExpireTime,
		"labels":     labels,
	}
}

func subscriptionJSON(sub *store.PubSubSubscription) map[string]any {
	labels := sub.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	out := map[string]any{
		"name":                      sub.Name,
		"topic":                     sub.Topic,
		"ackDeadlineSeconds":        sub.AckDeadlineSeconds,
		"labels":                    labels,
		"enableExactlyOnceDelivery": sub.EnableExactlyOnceDelivery,
	}
	if sub.Filter != "" {
		out["filter"] = sub.Filter
	}
	if sub.PushEndpoint != "" || sub.OidcServiceAccountEmail != "" {
		pc := map[string]any{"pushEndpoint": sub.PushEndpoint}
		if sub.OidcServiceAccountEmail != "" {
			pc["oidcToken"] = map[string]any{
				"serviceAccountEmail": sub.OidcServiceAccountEmail,
				"audience":            sub.OidcAudience,
			}
		}
		out["pushConfig"] = pc
	}
	if sub.DeadLetterTopic != "" {
		out["deadLetterPolicy"] = map[string]any{
			"deadLetterTopic":     sub.DeadLetterTopic,
			"maxDeliveryAttempts": sub.MaxDeliveryAttempts,
		}
	}
	return out
}

type restPushConfig struct {
	PushEndpoint string `json:"pushEndpoint"`
	OidcToken    *struct {
		ServiceAccountEmail string `json:"serviceAccountEmail"`
		Audience            string `json:"audience"`
	} `json:"oidcToken"`
}

func parseRESTPushConfig(pc *restPushConfig) (push, oidcEmail, oidcAud string) {
	if pc == nil {
		return "", "", ""
	}
	push = pc.PushEndpoint
	if pc.OidcToken != nil {
		oidcEmail = strings.TrimSpace(pc.OidcToken.ServiceAccountEmail)
		oidcAud = strings.TrimSpace(pc.OidcToken.Audience)
	}
	return push, oidcEmail, oidcAud
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
