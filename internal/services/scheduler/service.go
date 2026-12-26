package scheduler

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/gcperrors"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/httpegress"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/jwtutil"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/labtoken"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/restlab"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

// DefaultLocation is the lab default Scheduler location.
const DefaultLocation = "us-central1"

// Service serves Cloud Scheduler v1 REST (jobs CRUD + :run + best-effort ticker).
type Service struct {
	Store *store.Store
	Authz *authz.Evaluator

	// HTTPClient overrides the default httpegress client (tests / in-process delivery).
	HTTPClient *http.Client

	mu      sync.Mutex
	tickers map[string]context.CancelFunc
	client  *http.Client
}

type principalFunc func(*http.Request) (authn.Principal, bool)

// Mount registers Cloud Scheduler v1 REST routes.
// Colon methods (:run, :pause, :resume) are parsed from the job path segment.
func (s *Service) Mount(mux *http.ServeMux, principalFrom principalFunc) {
	if s.tickers == nil {
		s.tickers = map[string]context.CancelFunc{}
	}
	if s.HTTPClient != nil {
		s.client = s.HTTPClient
	} else if s.client == nil {
		s.client = httpegress.Client(5 * time.Second)
	}
	mux.HandleFunc("GET /v1/projects/{project}/locations/{location}/jobs", s.wrap(principalFrom, s.listJobs))
	mux.HandleFunc("POST /v1/projects/{project}/locations/{location}/jobs", s.wrap(principalFrom, s.createJob))
	mux.HandleFunc("GET /v1/projects/{project}/locations/{location}/jobs/{job}", s.wrap(principalFrom, s.getJob))
	mux.HandleFunc("PATCH /v1/projects/{project}/locations/{location}/jobs/{job}", s.wrap(principalFrom, s.patchJob))
	mux.HandleFunc("DELETE /v1/projects/{project}/locations/{location}/jobs/{job}", s.wrap(principalFrom, s.deleteJob))
	mux.HandleFunc("POST /v1/projects/{project}/locations/{location}/jobs/{job}", s.wrap(principalFrom, s.jobAction))
}

type handlerFunc func(w http.ResponseWriter, r *http.Request, p authn.Principal)

func (s *Service) wrap(principalFrom principalFunc, h handlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := principalFrom(r)
		if !ok {
			gcperrors.Unauthenticated(w, "")
			return
		}
		h(w, r, p)
	}
}

func (s *Service) require(p authn.Principal, permission, projectID string) error {
	ok, err := s.Authz.Evaluate(p.Email, p.IsRoot, permission, "projects/"+projectID)
	if err != nil {
		return err
	}
	if !ok {
		return errDenied
	}
	return nil
}

var errDenied = fmt.Errorf("permission denied")

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAuthzErr(w http.ResponseWriter, err error) {
	if err == errDenied {
		gcperrors.PermissionDenied(w, "")
		return
	}
	gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
}

func splitAction(seg string) (name, action string) {
	if i := strings.IndexByte(seg, ':'); i >= 0 {
		return seg[:i], seg[i+1:]
	}
	return seg, ""
}

func jobName(project, location, id string) string {
	return fmt.Sprintf("projects/%s/locations/%s/jobs/%s", project, location, id)
}

func (s *Service) createJob(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	if err := s.require(p, "cloudscheduler.jobs.create", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	if !restlab.RequireProjectAPIGates(w, s.Store, p, project, "cloudscheduler.googleapis.com") {
		return
	}
	jobID := r.URL.Query().Get("jobId")
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var body map[string]any
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &body); err != nil {
			gcperrors.InvalidArgument(w, "invalid JSON body")
			return
		}
	}
	if body == nil {
		body = map[string]any{}
	}
	if jobID == "" {
		if n, _ := body["name"].(string); n != "" {
			parts := strings.Split(n, "/")
			if len(parts) > 0 {
				jobID = parts[len(parts)-1]
			}
		}
	}
	if jobID == "" {
		gcperrors.InvalidArgument(w, "jobId is required")
		return
	}
	job := parseJobBody(project, location, jobID, body)
	if err := validateSchedulerJobName(body, project, location, jobID); err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	if err := validateSchedulerJob(job); err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	if !rejectBothHTTPAuthTokens(w, job.HTTPTargetJSON) {
		return
	}
	if job.HTTPTargetJSON != "" {
		var ht struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal([]byte(job.HTTPTargetJSON), &ht); err == nil && strings.TrimSpace(ht.URI) != "" {
			if err := httpegress.Validate(ht.URI); err != nil {
				gcperrors.InvalidArgument(w, err.Error())
				return
			}
		}
		if email := store.HTTPAuthServiceAccountEmail(job.HTTPTargetJSON); email != "" {
			if !restlab.RequireServiceAccountActAs(w, s.Authz, s.Store, p, email) {
				return
			}
		}
	}
	if !s.requirePubsubTargetPublish(w, p, job.PubsubTargetJSON) {
		return
	}
	created, err := s.Store.CreateSchedulerJob(job)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !created {
		gcperrors.WriteREST(w, http.StatusConflict, gcperrors.StatusAlreadyExists, "job already exists")
		return
	}
	s.registerTicker(job.Name)
	out, ok, err := s.Store.GetSchedulerJob(job.Name)
	if err != nil || !ok {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, "created job missing")
		return
	}
	writeJSON(w, http.StatusOK, toJobJSON(out))
}

func (s *Service) getJob(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	id, action := splitAction(r.PathValue("job"))
	if err := s.require(p, "cloudscheduler.jobs.get", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	if action != "" {
		gcperrors.WriteREST(w, http.StatusMethodNotAllowed, gcperrors.StatusInvalidArgument, "Method not allowed.")
		return
	}
	name := jobName(project, location, id)
	job, ok, err := s.Store.GetSchedulerJob(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Job not found")
		return
	}
	writeJSON(w, http.StatusOK, toJobJSON(job))
}

func (s *Service) listJobs(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	if err := s.require(p, "cloudscheduler.jobs.list", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	offset, limit, perr := parseSchedulerListPage(r)
	if perr != nil {
		gcperrors.InvalidArgument(w, perr.Error())
		return
	}
	list, err := s.Store.ListSchedulerJobs(project, location)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	items := make([]map[string]any, 0, len(list))
	for _, job := range list {
		items = append(items, toJobJSON(job))
	}
	if offset >= len(items) {
		writeJSON(w, http.StatusOK, map[string]any{"jobs": []map[string]any{}})
		return
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	out := map[string]any{"jobs": items[offset:end]}
	if end < len(items) {
		out["nextPageToken"] = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(end)))
	}
	writeJSON(w, http.StatusOK, out)
}

func parseSchedulerListPage(r *http.Request) (offset, limit int, err error) {
	limit = 100
	q := r.URL.Query()
	if raw := strings.TrimSpace(q.Get("pageSize")); raw != "" {
		n, perr := strconv.Atoi(raw)
		if perr != nil || n < 0 || n > 500 {
			return 0, 0, fmt.Errorf("Invalid value for pageSize")
		}
		if n > 0 {
			limit = n
		}
	}
	if raw := strings.TrimSpace(q.Get("pageToken")); raw != "" {
		decoded, derr := base64.RawURLEncoding.DecodeString(raw)
		if derr != nil {
			return 0, 0, fmt.Errorf("Invalid value for pageToken")
		}
		n, aerr := strconv.Atoi(string(decoded))
		if aerr != nil || n < 0 {
			return 0, 0, fmt.Errorf("Invalid value for pageToken")
		}
		offset = n
	}
	return offset, limit, nil
}

func (s *Service) patchJob(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	id, _ := splitAction(r.PathValue("job"))
	if err := s.require(p, "cloudscheduler.jobs.update", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	name := jobName(project, location, id)
	existing, ok, err := s.Store.GetSchedulerJob(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Job not found")
		return
	}
	rawBody, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var body map[string]any
	if len(bytes.TrimSpace(rawBody)) > 0 {
		if err := json.Unmarshal(rawBody, &body); err != nil {
			gcperrors.InvalidArgument(w, "invalid JSON body")
			return
		}
	}
	if body == nil {
		body = map[string]any{}
	}
	updateMask := strings.TrimSpace(r.URL.Query().Get("updateMask"))
	if updateMask == "" {
		if m, ok := body["updateMask"].(string); ok {
			updateMask = strings.TrimSpace(m)
		}
	}
	var maskParts []string
	if updateMask != "" {
		for _, part := range strings.Split(updateMask, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if !validSchedulerUpdateMaskField(part) {
				gcperrors.InvalidArgument(w, "invalid updateMask field: "+part)
				return
			}
			maskParts = append(maskParts, part)
		}
	}
	maskAllows := func(field string) bool {
		if len(maskParts) == 0 {
			return true
		}
		for _, part := range maskParts {
			if part == field || strings.HasPrefix(part, field+".") {
				return true
			}
		}
		return false
	}
	updated := existing
	if err := validateSchedulerJobName(body, project, location, id); err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	if schedule, ok := body["schedule"].(string); ok && maskAllows("schedule") {
		updated.Schedule = schedule
	}
	if tz, ok := body["timeZone"].(string); ok && maskAllows("timeZone") {
		updated.TimeZone = tz
	}
	if state, ok := body["state"].(string); ok && maskAllows("state") {
		updated.State = state
	}
	if desc, ok := body["description"].(string); ok && maskAllows("description") {
		updated.Description = desc
	}
	if deadline, ok := body["attemptDeadline"].(string); ok && maskAllows("attemptDeadline") {
		updated.AttemptDeadline = deadline
	}
	if rc, ok := body["retryConfig"].(map[string]any); ok && maskAllows("retryConfig") {
		raw, _ := json.Marshal(rc)
		updated.RetryConfigJSON = string(raw)
	}
	if ht, ok := body["httpTarget"].(map[string]any); ok && maskAllows("httpTarget") {
		updated.HTTPTargetJSON = mergeSchedulerHTTPTarget(existing.HTTPTargetJSON, ht, maskParts)
		updated.OIDCAudience = store.SchedulerOIDCAudience(updated.HTTPTargetJSON)
	}
	if pt, ok := body["pubsubTarget"].(map[string]any); ok && maskAllows("pubsubTarget") {
		raw, _ := json.Marshal(pt)
		updated.PubsubTargetJSON = string(raw)
	}
	if !rejectBothHTTPAuthTokens(w, updated.HTTPTargetJSON) {
		return
	}
	if updated.Schedule == "" {
		updated.Schedule = existing.Schedule
	}
	if updated.TimeZone == "" {
		updated.TimeZone = existing.TimeZone
	}
	if updated.State == "" {
		updated.State = existing.State
	}
	if updated.HTTPTargetJSON == "" {
		updated.HTTPTargetJSON = existing.HTTPTargetJSON
	}
	if updated.PubsubTargetJSON == "" {
		updated.PubsubTargetJSON = existing.PubsubTargetJSON
	}
	if updated.OIDCAudience == "" {
		updated.OIDCAudience = existing.OIDCAudience
	}
	updated.LastAttemptTime = existing.LastAttemptTime
	updated.CreatedAt = existing.CreatedAt
	if err := validateSchedulerJob(updated); err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	updated.NextRunTime = store.NextCronRunRFC3339(updated.Schedule, updated.TimeZone, time.Now().UTC())
	if updated.HTTPTargetJSON != "" {
		var ht struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal([]byte(updated.HTTPTargetJSON), &ht); err == nil && strings.TrimSpace(ht.URI) != "" {
			if err := httpegress.Validate(ht.URI); err != nil {
				gcperrors.InvalidArgument(w, err.Error())
				return
			}
		}
		if email := store.HTTPAuthServiceAccountEmail(updated.HTTPTargetJSON); email != "" {
			if !restlab.RequireServiceAccountActAs(w, s.Authz, s.Store, p, email) {
				return
			}
		}
	}
	if !s.requirePubsubTargetPublish(w, p, updated.PubsubTargetJSON) {
		return
	}
	if _, err := s.Store.UpdateSchedulerJob(updated); err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	s.registerTicker(name)
	out, _, _ := s.Store.GetSchedulerJob(name)
	writeJSON(w, http.StatusOK, toJobJSON(out))
}

func mergeSchedulerHTTPTarget(existing string, incoming map[string]any, maskParts []string) string {
	if len(maskParts) == 0 {
		raw, _ := json.Marshal(incoming)
		return string(raw)
	}
	hasNested := false
	replaceWhole := false
	for _, part := range maskParts {
		if part == "httpTarget" {
			replaceWhole = true
		}
		if strings.HasPrefix(part, "httpTarget.") {
			hasNested = true
		}
	}
	if replaceWhole || !hasNested {
		raw, _ := json.Marshal(incoming)
		return string(raw)
	}
	merged := map[string]any{}
	if strings.TrimSpace(existing) != "" {
		_ = json.Unmarshal([]byte(existing), &merged)
	}
	for _, part := range maskParts {
		if !strings.HasPrefix(part, "httpTarget.") {
			continue
		}
		sub := strings.TrimPrefix(part, "httpTarget.")
		if idx := strings.IndexByte(sub, '.'); idx > 0 {
			sub = sub[:idx]
		}
		if val, ok := incoming[sub]; ok {
			merged[sub] = val
		}
	}
	raw, _ := json.Marshal(merged)
	return string(raw)
}

func (s *Service) deleteJob(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	id, _ := splitAction(r.PathValue("job"))
	if err := s.require(p, "cloudscheduler.jobs.delete", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	name := jobName(project, location, id)
	s.stopTicker(name)
	ok, err := s.Store.DeleteSchedulerJob(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Job not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

func (s *Service) jobAction(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	id, action := splitAction(r.PathValue("job"))
	switch action {
	case "run":
		s.runJob(w, r, p, project, location, id)
	case "pause":
		s.setJobState(w, r, p, project, location, id, "PAUSED")
	case "resume":
		s.setJobState(w, r, p, project, location, id, "ENABLED")
	default:
		gcperrors.NotFound(w, "unknown Scheduler method")
	}
}

func (s *Service) setJobState(w http.ResponseWriter, _ *http.Request, p authn.Principal, project, location, id, state string) {
	if err := s.require(p, "cloudscheduler.jobs.update", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	name := jobName(project, location, id)
	job, ok, err := s.Store.GetSchedulerJob(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Job not found")
		return
	}
	if state == "ENABLED" {
		if email := store.HTTPAuthServiceAccountEmail(job.HTTPTargetJSON); email != "" {
			if !restlab.RequireServiceAccountActAs(w, s.Authz, s.Store, p, email) {
				return
			}
		}
		if !s.requirePubsubTargetPublish(w, p, job.PubsubTargetJSON) {
			return
		}
	}
	job.State = state
	if _, err := s.Store.UpdateSchedulerJob(job); err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if state == "ENABLED" {
		s.registerTicker(name)
	} else {
		s.stopTicker(name)
	}
	out, _, _ := s.Store.GetSchedulerJob(name)
	writeJSON(w, http.StatusOK, toJobJSON(out))
}

func (s *Service) runJob(w http.ResponseWriter, _ *http.Request, p authn.Principal, project, location, id string) {
	if err := s.require(p, "cloudscheduler.jobs.run", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	name := jobName(project, location, id)
	job, ok, err := s.Store.GetSchedulerJob(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Job not found")
		return
	}
	if !rejectBothHTTPAuthTokens(w, job.HTTPTargetJSON) {
		return
	}
	if email := store.HTTPAuthServiceAccountEmail(job.HTTPTargetJSON); email != "" {
		if !restlab.RequireServiceAccountActAs(w, s.Authz, s.Store, p, email) {
			return
		}
	}
	if !s.requirePubsubTargetPublish(w, p, job.PubsubTargetJSON) {
		return
	}
	s.fire(job)
	out, _, _ := s.Store.GetSchedulerJob(name)
	writeJSON(w, http.StatusOK, toJobJSON(out))
}

func (s *Service) requirePubsubTargetPublish(w http.ResponseWriter, p authn.Principal, pubsubTargetJSON string) bool {
	if strings.TrimSpace(pubsubTargetJSON) == "" {
		return true
	}
	var pt struct {
		TopicName string `json:"topicName"`
	}
	if err := json.Unmarshal([]byte(pubsubTargetJSON), &pt); err != nil || strings.TrimSpace(pt.TopicName) == "" {
		return true
	}
	resource := pubsubPublishResource(pt.TopicName)
	if resource == "" {
		gcperrors.InvalidArgument(w, "invalid pubsubTarget.topicName")
		return false
	}
	ok, err := s.Authz.Evaluate(p.Email, p.IsRoot, "pubsub.topics.publish", resource)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return false
	}
	if !ok {
		gcperrors.PermissionDenied(w, "")
		return false
	}
	return true
}

// pubsubPublishResource is the IAM resource for pubsub.topics.publish.
// Only projects/{project}/topics/{topic} is valid. The evaluator still unions
// the project parent, so a project binding allows that topic. Any other name
// returns empty; the caller rejects it and must not authorize the project instead.
func pubsubPublishResource(topicName string) string {
	topicName = strings.TrimSpace(topicName)
	parts := strings.Split(topicName, "/")
	if len(parts) == 4 && parts[0] == "projects" && parts[2] == "topics" && parts[1] != "" && parts[3] != "" {
		return topicName
	}
	return ""
}

// rejectBothHTTPAuthTokens rejects a job that sets both httpTarget.oidcToken and
// httpTarget.oauthToken. Create and update return HTTP 400 before store and before fire.
func rejectBothHTTPAuthTokens(w http.ResponseWriter, httpJSON string) bool {
	if !httpTargetSetsBothAuth(httpJSON) {
		return true
	}
	gcperrors.InvalidArgument(w, "httpTarget.oidcToken and httpTarget.oauthToken are mutually exclusive")
	return false
}

func httpTargetSetsBothAuth(httpJSON string) bool {
	if strings.TrimSpace(httpJSON) == "" {
		return false
	}
	var ht struct {
		OidcToken  json.RawMessage `json:"oidcToken"`
		OauthToken json.RawMessage `json:"oauthToken"`
	}
	if err := json.Unmarshal([]byte(httpJSON), &ht); err != nil {
		return false
	}
	return authTokenFieldPresent(ht.OidcToken) && authTokenFieldPresent(ht.OauthToken)
}

func authTokenFieldPresent(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null"
}

func validateSchedulerJobName(body map[string]any, project, location, jobID string) error {
	raw, ok := body["name"].(string)
	if !ok || strings.TrimSpace(raw) == "" {
		return nil
	}
	want := jobName(project, location, jobID)
	if strings.TrimSpace(raw) != want {
		return fmt.Errorf("job name must match %s", want)
	}
	return nil
}

func validSchedulerUpdateMaskField(part string) bool {
	field := part
	if idx := strings.IndexByte(field, '.'); idx >= 0 {
		field = field[:idx]
	}
	switch field {
	case "schedule", "timeZone", "state", "httpTarget", "pubsubTarget", "description", "retryConfig", "attemptDeadline":
		return true
	default:
		return false
	}
}

func validateSchedulerJob(job store.SchedulerJob) error {
	schedule := strings.TrimSpace(job.Schedule)
	if schedule == "" {
		return fmt.Errorf("schedule is required")
	}
	switch strings.TrimSpace(job.State) {
	case "", "ENABLED", "PAUSED", "STATE_UNSPECIFIED":
	default:
		return fmt.Errorf("invalid state %q", job.State)
	}
	if deadline := strings.TrimSpace(job.AttemptDeadline); deadline != "" {
		d, err := time.ParseDuration(deadline)
		if err != nil || d <= 0 || d > 30*time.Minute {
			return fmt.Errorf("invalid attemptDeadline %q", job.AttemptDeadline)
		}
	}
	if rc := strings.TrimSpace(job.RetryConfigJSON); rc != "" {
		var cfg struct {
			MaxRetryDuration string `json:"maxRetryDuration"`
			MinBackoff       string `json:"minBackoff"`
			MaxBackoff       string `json:"maxBackoff"`
			MaxDoublings     *int   `json:"maxDoublings"`
			RetryCount       *int   `json:"retryCount"`
		}
		if err := json.Unmarshal([]byte(rc), &cfg); err != nil {
			return fmt.Errorf("invalid retryConfig")
		}
		for _, value := range []string{cfg.MaxRetryDuration, cfg.MinBackoff, cfg.MaxBackoff} {
			if strings.TrimSpace(value) == "" {
				continue
			}
			d, err := time.ParseDuration(value)
			if err != nil || d < 0 {
				return fmt.Errorf("invalid retryConfig duration %q", value)
			}
		}
		if cfg.MaxDoublings != nil && *cfg.MaxDoublings < 0 {
			return fmt.Errorf("invalid retryConfig.maxDoublings")
		}
		if cfg.RetryCount != nil && *cfg.RetryCount < 0 {
			return fmt.Errorf("invalid retryConfig.retryCount")
		}
	}
	tz := strings.TrimSpace(job.TimeZone)
	if tz != "" {
		if _, err := time.LoadLocation(tz); err != nil {
			return fmt.Errorf("invalid timeZone %q", tz)
		}
	}
	if store.NextCronRunRFC3339(schedule, tz, time.Now().UTC()) == "" {
		return fmt.Errorf("invalid schedule expression %q", schedule)
	}
	if job.HTTPTargetJSON != "" {
		var ht struct {
			URI        string `json:"uri"`
			HttpMethod string `json:"httpMethod"`
			Body       string `json:"body"`
		}
		if err := json.Unmarshal([]byte(job.HTTPTargetJSON), &ht); err != nil {
			return fmt.Errorf("invalid httpTarget")
		}
		if strings.TrimSpace(ht.URI) == "" {
			return fmt.Errorf("httpTarget.uri is required")
		}
		switch strings.ToUpper(strings.TrimSpace(ht.HttpMethod)) {
		case "", "GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS":
		default:
			return fmt.Errorf("invalid httpTarget.httpMethod %q", ht.HttpMethod)
		}
		if strings.TrimSpace(ht.Body) != "" {
			if _, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ht.Body)); err != nil {
				return fmt.Errorf("httpTarget.body must be base64")
			}
		}
	}
	if job.PubsubTargetJSON != "" {
		var pt struct {
			TopicName string `json:"topicName"`
			Data      string `json:"data"`
		}
		if err := json.Unmarshal([]byte(job.PubsubTargetJSON), &pt); err != nil {
			return fmt.Errorf("invalid pubsubTarget")
		}
		if strings.TrimSpace(pt.TopicName) == "" {
			return fmt.Errorf("pubsubTarget.topicName is required")
		}
		if strings.TrimSpace(pt.Data) != "" {
			if _, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pt.Data)); err != nil {
				return fmt.Errorf("pubsubTarget.data must be base64")
			}
		}
	}
	return nil
}

func parseJobBody(project, location, jobID string, body map[string]any) store.SchedulerJob {
	schedule, _ := body["schedule"].(string)
	tz, _ := body["timeZone"].(string)
	state, _ := body["state"].(string)
	description, _ := body["description"].(string)
	attemptDeadline, _ := body["attemptDeadline"].(string)
	httpJSON := ""
	pubsubJSON := ""
	retryJSON := ""
	oidcAud := ""
	if ht, ok := body["httpTarget"].(map[string]any); ok {
		raw, _ := json.Marshal(ht)
		httpJSON = string(raw)
		oidcAud = store.SchedulerOIDCAudience(httpJSON)
	}
	if pt, ok := body["pubsubTarget"].(map[string]any); ok {
		raw, _ := json.Marshal(pt)
		pubsubJSON = string(raw)
	}
	if rc, ok := body["retryConfig"].(map[string]any); ok {
		raw, _ := json.Marshal(rc)
		retryJSON = string(raw)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	return store.SchedulerJob{
		Name:             jobName(project, location, jobID),
		ProjectID:        project,
		Location:         location,
		JobID:            jobID,
		Schedule:         schedule,
		TimeZone:         tz,
		State:            state,
		Description:      description,
		AttemptDeadline:  attemptDeadline,
		RetryConfigJSON:  retryJSON,
		HTTPTargetJSON:   httpJSON,
		PubsubTargetJSON: pubsubJSON,
		OIDCAudience:     oidcAud,
		NextRunTime:      store.NextCronRunRFC3339(schedule, tz, time.Now().UTC()),
		CreatedAt:        now,
		UpdatedAt:        now,
	}
}

func toJobJSON(job store.SchedulerJob) map[string]any {
	out := map[string]any{
		"name":           job.Name,
		"schedule":       job.Schedule,
		"timeZone":       job.TimeZone,
		"state":          job.State,
		"userUpdateTime": job.UpdatedAt,
	}
	if job.Description != "" {
		out["description"] = job.Description
	}
	if job.AttemptDeadline != "" {
		out["attemptDeadline"] = job.AttemptDeadline
	}
	if strings.TrimSpace(job.RetryConfigJSON) != "" {
		var rc any
		_ = json.Unmarshal([]byte(job.RetryConfigJSON), &rc)
		out["retryConfig"] = rc
	}
	if job.LastAttemptTime != "" {
		out["lastAttemptTime"] = job.LastAttemptTime
	}
	if job.NextRunTime != "" {
		out["scheduleTime"] = job.NextRunTime
	}
	if job.HTTPTargetJSON != "" {
		var ht any
		_ = json.Unmarshal([]byte(job.HTTPTargetJSON), &ht)
		out["httpTarget"] = ht
	}
	if job.PubsubTargetJSON != "" {
		var pt any
		_ = json.Unmarshal([]byte(job.PubsubTargetJSON), &pt)
		out["pubsubTarget"] = pt
	}
	return out
}

func (s *Service) registerTicker(name string) {
	s.stopTicker(name)
	job, ok, err := s.Store.GetSchedulerJob(name)
	if err != nil || !ok || job.State != "ENABLED" {
		return
	}
	interval := tickerInterval(job.Schedule)
	if interval <= 0 {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.mu.Lock()
	s.tickers[name] = cancel
	s.mu.Unlock()
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				j, ok, err := s.Store.GetSchedulerJob(name)
				if err != nil || !ok || j.State != "ENABLED" {
					return
				}
				s.fire(j)
			}
		}
	}()
}

func (s *Service) stopTicker(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cancel, ok := s.tickers[name]; ok {
		cancel()
		delete(s.tickers, name)
	}
}

// tickerInterval returns a positive duration for every-minute cron theatre, else 0 (schedule-only / :run).
func tickerInterval(schedule string) time.Duration {
	schedule = strings.TrimSpace(schedule)
	switch schedule {
	case "* * * * *", "*/1 * * * *":
		return time.Minute
	}
	if strings.HasPrefix(schedule, "*/") {
		rest := strings.TrimPrefix(schedule, "*/")
		fields := strings.Fields(rest)
		if len(fields) >= 1 {
			var n int
			if _, err := fmt.Sscanf(fields[0], "%d", &n); err == nil && n > 0 && n <= 60 {
				return time.Duration(n) * time.Minute
			}
		}
	}
	return 0
}

func (s *Service) fire(job store.SchedulerJob) {
	_ = s.Store.MarkSchedulerJobAttempt(job.Name)
	if job.HTTPTargetJSON != "" && !httpTargetSetsBothAuth(job.HTTPTargetJSON) {
		var ht struct {
			URI        string            `json:"uri"`
			HttpMethod string            `json:"httpMethod"`
			Headers    map[string]string `json:"headers"`
			Body       string            `json:"body"`
		}
		if err := json.Unmarshal([]byte(job.HTTPTargetJSON), &ht); err == nil && ht.URI != "" {
			if err := httpegress.Validate(ht.URI); err != nil {
				return
			}
			method := ht.HttpMethod
			if method == "" {
				method = http.MethodPost
			}
			var body []byte
			if ht.Body != "" {
				if decoded, err := base64.StdEncoding.DecodeString(ht.Body); err == nil {
					body = decoded
				} else {
					body = []byte(ht.Body)
				}
			}
			authHeader := s.httpDispatchAuthHeader(job, ht.URI)
			// Lab catcher: record without outbound HTTP. The minted Authorization is stored on the delivery.
			if u, perr := url.Parse(ht.URI); perr == nil && httpegress.IsLabCatcher(u, strings.ToLower(u.Scheme)) {
				store.RecordHTTPCatcherDelivery(string(body), authHeader)
			} else {
				req, err := http.NewRequest(method, ht.URI, bytes.NewReader(body))
				if err == nil {
					for k, v := range ht.Headers {
						req.Header.Set(k, v)
					}
					// After user headers so a caller-supplied Authorization cannot replace the minted token.
					if authHeader != "" {
						req.Header.Set("Authorization", authHeader)
					}
					resp, err := s.client.Do(req)
					if err == nil {
						_ = resp.Body.Close()
					}
				}
			}
		}
	}
	if job.PubsubTargetJSON != "" {
		var pt struct {
			TopicName string `json:"topicName"`
			Data      string `json:"data"`
		}
		if err := json.Unmarshal([]byte(job.PubsubTargetJSON), &pt); err == nil && pubsubPublishResource(pt.TopicName) != "" {
			var data []byte
			if pt.Data != "" {
				if decoded, err := base64.StdEncoding.DecodeString(pt.Data); err == nil {
					data = decoded
				} else {
					data = []byte(pt.Data)
				}
			}
			_, _ = s.Store.Publish(pt.TopicName, data, nil)
		}
	}
}

// httpDispatchAuthHeader mints Authorization for oidcToken (RS256 lab OIDC) or oauthToken (lab Bearer).
// Empty when the job names no service account, so callers do not invent a header.
func (s *Service) httpDispatchAuthHeader(job store.SchedulerJob, targetURL string) string {
	email := store.HTTPAuthServiceAccountEmail(job.HTTPTargetJSON)
	if email == "" {
		return ""
	}
	_ = s.Store.EnsureServiceAccount(job.ProjectID, email, "scheduler dispatch SA")
	tok := mintHTTPDispatchAuth(s.Store, job.HTTPTargetJSON, email, targetURL)
	if tok == "" {
		return ""
	}
	return "Bearer " + tok
}

// mintHTTPDispatchAuth mints oidcToken (RS256 lab OIDC with audience) or oauthToken (lab Bearer).
// OIDC audience defaults to the target URL when omitted (GCP-shaped).
func mintHTTPDispatchAuth(tokens labtoken.TokenStore, httpJSON, email, targetURL string) string {
	if store.HTTPAuthUsesOIDC(httpJSON) {
		aud := store.HTTPOIDCAudience(httpJSON)
		if aud == "" {
			aud = strings.TrimSpace(targetURL)
		}
		tok, err := jwtutil.SignServiceAccountOIDC(email, aud, time.Now().UTC())
		if err != nil {
			return ""
		}
		return tok
	}
	tok, _, err := labtoken.Mint(tokens, email, labtoken.DefaultLifetime)
	if err != nil {
		return ""
	}
	return tok
}
