package cloudbuild

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/compute"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/gcperrors"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/labtoken"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/restlab"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

// DefaultLocation is the lab default Cloud Build location for triggers.
const DefaultLocation = "global"

// Service serves Cloud Build REST v1 (builds, triggers, nested step execution).
type Service struct {
	Store *store.Store
	Authz *authz.Evaluator
	// Invoker is optional, like Cloud Run. Unset uses compute.NewInvokerFromEnv.
	Invoker compute.Invoker
	// StepRunner is optional; tests inject a runner. Unset uses EngineRunner.
	StepRunner StepRunner
}

type principalFunc func(*http.Request) (authn.Principal, bool)

// Mount registers Cloud Build v1 REST routes.
// Colon methods are parsed from wildcard path segments via splitColonAction.
func (s *Service) Mount(mux *http.ServeMux, principalFrom principalFunc) {
	mux.HandleFunc("POST /v1/projects/{project}/builds", s.wrap(principalFrom, s.createBuildGlobal))
	mux.HandleFunc("GET /v1/projects/{project}/builds", s.wrap(principalFrom, s.listBuildsGlobal))
	mux.HandleFunc("GET /v1/projects/{project}/builds/{build}/logs", s.wrap(principalFrom, s.getBuildLogsGlobal))
	mux.HandleFunc("GET /v1/projects/{project}/builds/{build}", s.wrap(principalFrom, s.getBuildGlobal))
	mux.HandleFunc("POST /v1/projects/{project}/builds/{build}", s.wrap(principalFrom, s.buildPOSTActionGlobal))

	mux.HandleFunc("POST /v1/projects/{project}/locations/{location}/builds", s.wrap(principalFrom, s.createBuildRegional))
	mux.HandleFunc("GET /v1/projects/{project}/locations/{location}/builds", s.wrap(principalFrom, s.listBuildsRegional))
	mux.HandleFunc("GET /v1/projects/{project}/locations/{location}/builds/{build}/logs", s.wrap(principalFrom, s.getBuildLogsRegional))
	mux.HandleFunc("GET /v1/projects/{project}/locations/{location}/builds/{build}", s.wrap(principalFrom, s.getBuildRegional))
	mux.HandleFunc("POST /v1/projects/{project}/locations/{location}/builds/{build}", s.wrap(principalFrom, s.buildPOSTActionRegional))

	// Global triggers only on this Mount. Regional .../locations/{loc}/triggers
	// is shared with Eventarc via server.registerLocationTriggers.
	mux.HandleFunc("GET /v1/projects/{project}/triggers", s.wrap(principalFrom, s.listTriggers))
	mux.HandleFunc("POST /v1/projects/{project}/triggers", s.wrap(principalFrom, s.createTrigger))
	mux.HandleFunc("GET /v1/projects/{project}/triggers/{trigger}", s.wrap(principalFrom, s.getTrigger))
	mux.HandleFunc("POST /v1/projects/{project}/triggers/{trigger}", s.wrap(principalFrom, s.triggerPOSTAction))
	mux.HandleFunc("DELETE /v1/projects/{project}/triggers/{trigger}", s.wrap(principalFrom, s.deleteTrigger))

	mux.HandleFunc("POST /v1/projects/{project}/locations/{location}/workerPools", s.wrap(principalFrom, s.createWorkerPool))
	mux.HandleFunc("GET /v1/projects/{project}/locations/{location}/workerPools", s.wrap(principalFrom, s.listWorkerPools))
	mux.HandleFunc("GET /v1/projects/{project}/locations/{location}/workerPools/{pool}", s.wrap(principalFrom, s.getWorkerPool))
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

func splitColonAction(seg string) (name, action string) {
	if i := strings.IndexByte(seg, ':'); i >= 0 {
		return seg[:i], seg[i+1:]
	}
	return seg, ""
}

func buildName(project, location, id string) string {
	if location == "" || location == "global" {
		return fmt.Sprintf("projects/%s/builds/%s", project, id)
	}
	return fmt.Sprintf("projects/%s/locations/%s/builds/%s", project, location, id)
}

// buildLogURL points at the buffered logs endpoint of the same API listener
// the client used. Real Cloud Build returns a Cloud Logging/Console URL; a
// host-relative API URL keeps the emulator log link usable without rewriting
// the loopback address returned to remote clients.
func buildLogURL(r *http.Request, name string) string {
	scheme := "http"
	host := ""
	if r != nil {
		if r.TLS != nil {
			scheme = "https"
		}
		host = strings.TrimSpace(r.Host)
	}
	if host == "" {
		host = "127.0.0.1:4588"
	}
	return fmt.Sprintf("%s://%s/v1/%s/logs", scheme, host, name)
}

func triggerName(project, location, id string) string {
	if location == "" || location == "global" {
		return fmt.Sprintf("projects/%s/triggers/%s", project, id)
	}
	return fmt.Sprintf("projects/%s/locations/%s/triggers/%s", project, location, id)
}

func (s *Service) createBuildGlobal(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	s.createBuild(w, r, p, r.PathValue("project"), "global")
}

func (s *Service) createBuildRegional(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	s.createBuild(w, r, p, r.PathValue("project"), r.PathValue("location"))
}

func (s *Service) createBuild(w http.ResponseWriter, r *http.Request, p authn.Principal, project, location string) {
	if err := s.require(p, "cloudbuild.builds.create", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	if !restlab.RequireProjectAPIGates(w, s.Store, p, project, "cloudbuild.googleapis.com") {
		return
	}
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body == nil {
		body = map[string]any{}
	}
	if !s.requireWorkerPoolUse(w, p, body) {
		return
	}
	if !s.requireBuildServiceAccountActAs(w, p, project, body) {
		return
	}
	if err := validateBuildSourceAndLogs(body); err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	buildID := store.NewCbBuildID()
	name := buildName(project, location, buildID)
	body["steps"] = ensureStepStatus(body["steps"], "WORKING")
	raw, _ := json.Marshal(body)
	logURL := ""
	if v, ok := body["logUrl"].(string); ok {
		logURL = strings.TrimSpace(v)
	}
	if logURL == "" {
		logURL = buildLogURL(r, name)
	}
	created, err := s.Store.CreateCbBuild(store.CbBuild{
		Name: name, ProjectID: project, Location: location, BuildID: buildID,
		Status: "WORKING", StatusDetail: "build accepted", BuildJSON: string(raw), LogURL: logURL,
		CreatorEmail: p.Email, SeedVisible: seedVisibleForPrincipal(p, body),
	})
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !created {
		gcperrors.WriteREST(w, http.StatusConflict, gcperrors.StatusAlreadyExists, "build already exists")
		return
	}
	b, _, _ := s.Store.GetCbBuild(name)
	buildObj := toBuildJSON(b)
	writeJSON(w, http.StatusOK, map[string]any{
		"name": "operations/" + buildID,
		"metadata": map[string]any{
			"@type": "type.googleapis.com/google.devtools.cloudbuild.v1.BuildOperationMetadata",
			"build": buildObj,
		},
		"done": false,
	})
	s.runSteps(r.Context(), b)
}

func (s *Service) listBuildsGlobal(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	s.listBuilds(w, r, p, r.PathValue("project"), "")
}

func (s *Service) listBuildsRegional(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	s.listBuilds(w, r, p, r.PathValue("project"), r.PathValue("location"))
}

func (s *Service) listBuilds(w http.ResponseWriter, r *http.Request, p authn.Principal, project, location string) {
	if err := s.require(p, "cloudbuild.builds.list", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	list, err := s.Store.ListCbBuilds(project, location)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	offset, limit, perr := restlab.ParsePageParams(r, 100, 1000)
	if perr != nil {
		gcperrors.InvalidArgument(w, perr.Error())
		return
	}
	// Real GCP: any principal with cloudbuild.builds.list sees all project builds.
	items := make([]map[string]any, 0, len(list))
	for _, b := range list {
		items = append(items, toBuildJSON(b))
	}
	page, next := restlab.PageSlice(items, offset, limit)
	out := map[string]any{"builds": page}
	if next != "" {
		out["nextPageToken"] = next
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Service) getBuildGlobal(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	s.getBuild(w, r, p, r.PathValue("project"), "global", r.PathValue("build"))
}

func (s *Service) getBuildRegional(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	s.getBuild(w, r, p, r.PathValue("project"), r.PathValue("location"), r.PathValue("build"))
}

func (s *Service) getBuild(w http.ResponseWriter, _ *http.Request, p authn.Principal, project, location, buildSeg string) {
	if err := s.require(p, "cloudbuild.builds.get", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	id, _ := splitColonAction(buildSeg)
	name := buildName(project, location, id)
	b, ok, err := s.Store.GetCbBuild(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		// Legacy clients may pass only build id against the global path for a regional build.
		b, ok, err = s.Store.GetCbBuildByID(project, id)
		if err != nil {
			gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
			return
		}
		if !ok {
			gcperrors.NotFound(w, "Build not found")
			return
		}
	}
	// Real GCP: cloudbuild.builds.get on the project is sufficient (no per-creator ACL).
	writeJSON(w, http.StatusOK, toBuildJSON(b))
}

func (s *Service) getBuildLogsGlobal(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	s.getBuildLogs(w, r, p, r.PathValue("project"), "global", r.PathValue("build"))
}

func (s *Service) getBuildLogsRegional(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	s.getBuildLogs(w, r, p, r.PathValue("project"), r.PathValue("location"), r.PathValue("build"))
}

func (s *Service) getBuildLogs(w http.ResponseWriter, _ *http.Request, p authn.Principal, project, location, buildSeg string) {
	if err := s.require(p, "cloudbuild.builds.get", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	id, _ := splitColonAction(buildSeg)
	name := buildName(project, location, id)
	b, ok, err := s.Store.GetCbBuild(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		b, ok, err = s.Store.GetCbBuildByID(project, id)
		if err != nil {
			gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
			return
		}
		if !ok {
			gcperrors.NotFound(w, "Build not found")
			return
		}
		name = b.Name
	}
	text, found, err := s.Store.GetCbBuildLogs(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !found {
		gcperrors.NotFound(w, "Build not found")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(text))
}

func (s *Service) buildPOSTActionGlobal(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	s.buildPOSTAction(w, r, p, r.PathValue("project"), "global", r.PathValue("build"))
}

func (s *Service) buildPOSTActionRegional(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	s.buildPOSTAction(w, r, p, r.PathValue("project"), r.PathValue("location"), r.PathValue("build"))
}

func (s *Service) buildPOSTAction(w http.ResponseWriter, r *http.Request, p authn.Principal, project, location, buildSeg string) {
	id, action := splitColonAction(buildSeg)
	switch action {
	case "cancel":
		s.cancelBuild(w, r, p, project, location, id)
	case "retry":
		s.retryBuild(w, r, p, project, location, id)
	default:
		gcperrors.NotFound(w, "unknown Cloud Build method")
	}
}

func (s *Service) cancelBuild(w http.ResponseWriter, _ *http.Request, p authn.Principal, project, location, id string) {
	if err := s.require(p, "cloudbuild.builds.update", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	name := buildName(project, location, id)
	b, ok, err := s.Store.GetCbBuild(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		b, ok, err = s.Store.GetCbBuildByID(project, id)
		if err != nil {
			gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
			return
		}
		if !ok {
			gcperrors.NotFound(w, "Build not found")
			return
		}
		name = b.Name
	}
	out, ok, err := s.Store.CancelCbBuildDeepen(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Build not found")
		return
	}
	writeJSON(w, http.StatusOK, toBuildJSON(out))
}

func (s *Service) retryBuild(w http.ResponseWriter, r *http.Request, p authn.Principal, project, location, id string) {
	if err := s.require(p, "cloudbuild.builds.create", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	name := buildName(project, location, id)
	src, ok, err := s.Store.GetCbBuild(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		src, ok, err = s.Store.GetCbBuildByID(project, id)
		if err != nil {
			gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
			return
		}
		if !ok {
			gcperrors.NotFound(w, "Build not found")
			return
		}
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(src.BuildJSON), &cfg); err != nil {
		cfg = map[string]any{}
	}
	if !s.requireWorkerPoolUse(w, p, cfg) {
		return
	}
	if !s.requireBuildServiceAccountActAs(w, p, project, cfg) {
		return
	}
	if err := validateBuildSourceAndLogs(cfg); err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	retryLoc := src.Location
	if location != "" && location != "global" {
		retryLoc = location
	}
	buildID := store.NewCbBuildID()
	newName := buildName(project, retryLoc, buildID)
	created, err := s.Store.CreateCbBuild(store.CbBuild{
		Name: newName, ProjectID: project, Location: retryLoc, BuildID: buildID,
		Status: "WORKING", StatusDetail: "retry of " + src.BuildID, BuildJSON: src.BuildJSON,
		CreatorEmail: p.Email, SeedVisible: seedVisibleForPrincipal(p, cfg),
		LogURL: buildLogURL(r, newName),
	})
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !created {
		gcperrors.WriteREST(w, http.StatusConflict, gcperrors.StatusAlreadyExists, "build already exists")
		return
	}
	b, _, _ := s.Store.GetCbBuild(newName)
	buildObj := toBuildJSON(b)
	writeJSON(w, http.StatusOK, map[string]any{
		"name": "operations/" + buildID,
		"metadata": map[string]any{
			"@type": "type.googleapis.com/google.devtools.cloudbuild.v1.BuildOperationMetadata",
			"build": buildObj,
		},
		"done": false,
	})
	s.runSteps(r.Context(), b)
}

func (s *Service) createTrigger(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	if location == "" {
		location = DefaultLocation
	}
	if err := s.require(p, "cloudbuild.triggers.create", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	if !restlab.RequireProjectAPIGates(w, s.Store, p, project, "cloudbuild.googleapis.com") {
		return
	}
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body == nil {
		body = map[string]any{}
	}
	if !s.requireTriggerServiceAccountActAs(w, p, project, body) {
		return
	}
	triggerID := ""
	if id, _ := body["id"].(string); id != "" {
		triggerID = id
	}
	if triggerID == "" {
		if n, _ := body["name"].(string); n != "" {
			triggerID = n
		}
	}
	if triggerID == "" {
		triggerID = store.NewCbTriggerID()
	}
	name := triggerName(project, location, triggerID)
	body["id"] = triggerID
	body["name"] = triggerID
	body["resourceName"] = name
	raw, _ := json.Marshal(body)
	created, err := s.Store.CreateCbTrigger(store.CbTrigger{
		Name: name, ProjectID: project, Location: location, TriggerID: triggerID, TriggerJSON: string(raw),
	})
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !created {
		gcperrors.WriteREST(w, http.StatusConflict, gcperrors.StatusAlreadyExists, "trigger already exists")
		return
	}
	out, ok, err := s.Store.GetCbTrigger(name)
	if err != nil || !ok {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, "created trigger missing")
		return
	}
	writeJSON(w, http.StatusOK, toTriggerJSON(out))
}

// CreateTriggerHTTP is used by the shared regional trigger mux.
func (s *Service) CreateTriggerHTTP(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	s.createTrigger(w, r, p)
}

// ListTriggersHTTP lists Cloud Build regional triggers.
func (s *Service) ListTriggersHTTP(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	s.listTriggers(w, r, p)
}

// GetTriggerHTTP returns true when the trigger was found or an error was written.
func (s *Service) GetTriggerHTTP(w http.ResponseWriter, r *http.Request, p authn.Principal) bool {
	project := r.PathValue("project")
	location := r.PathValue("location")
	if location == "" {
		location = DefaultLocation
	}
	id, action := splitColonAction(r.PathValue("trigger"))
	if action != "" {
		return false
	}
	t, ok, err := s.Store.GetCbTrigger(triggerName(project, location, id))
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return true
	}
	if !ok {
		return false
	}
	if err := s.require(p, "cloudbuild.triggers.get", project); err != nil {
		writeAuthzErr(w, err)
		return true
	}
	writeJSON(w, http.StatusOK, toTriggerJSON(t))
	return true
}

// DeleteTriggerHTTP deletes a Cloud Build regional trigger when present.
func (s *Service) DeleteTriggerHTTP(w http.ResponseWriter, r *http.Request, p authn.Principal) bool {
	project := r.PathValue("project")
	location := r.PathValue("location")
	if location == "" {
		location = DefaultLocation
	}
	id, _ := splitColonAction(r.PathValue("trigger"))
	name := triggerName(project, location, id)
	_, ok, err := s.Store.GetCbTrigger(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return true
	}
	if !ok {
		return false
	}
	if err := s.require(p, "cloudbuild.triggers.delete", project); err != nil {
		writeAuthzErr(w, err)
		return true
	}
	ok, err = s.Store.DeleteCbTrigger(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return true
	}
	if !ok {
		return false
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("{}"))
	return true
}

// TriggerPOSTActionHTTP runs Cloud Build regional trigger actions (:run).
func (s *Service) TriggerPOSTActionHTTP(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	s.triggerPOSTAction(w, r, p)
}

func (s *Service) listTriggers(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	if location == "" {
		location = DefaultLocation
	}
	if err := s.require(p, "cloudbuild.triggers.list", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	list, err := s.Store.ListCbTriggers(project, location)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	items := make([]map[string]any, 0, len(list))
	for _, t := range list {
		items = append(items, toTriggerJSON(t))
	}
	writeJSON(w, http.StatusOK, map[string]any{"triggers": items})
}

func (s *Service) getTrigger(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	if location == "" {
		location = DefaultLocation
	}
	id, action := splitColonAction(r.PathValue("trigger"))
	if action != "" {
		gcperrors.NotFound(w, "unknown Cloud Build method")
		return
	}
	if err := s.require(p, "cloudbuild.triggers.get", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	t, ok, err := s.Store.GetCbTrigger(triggerName(project, location, id))
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Trigger not found")
		return
	}
	writeJSON(w, http.StatusOK, toTriggerJSON(t))
}

func (s *Service) triggerPOSTAction(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	if location == "" {
		location = DefaultLocation
	}
	id, action := splitColonAction(r.PathValue("trigger"))
	switch action {
	case "run":
		s.runTrigger(w, r, p, project, location, id)
	default:
		gcperrors.NotFound(w, "unknown Cloud Build method")
	}
}

func (s *Service) runTrigger(w http.ResponseWriter, r *http.Request, p authn.Principal, project, location, id string) {
	if err := s.require(p, "cloudbuild.builds.create", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	trig, ok, err := s.Store.GetCbTrigger(triggerName(project, location, id))
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Trigger not found")
		return
	}
	var trigCfg map[string]any
	_ = json.Unmarshal([]byte(trig.TriggerJSON), &trigCfg)
	if !s.requireTriggerServiceAccountActAs(w, p, project, trigCfg) {
		return
	}
	// Consume optional RepoSource body; theatre ignores SCM and creates a WORKING build.
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body == nil {
		body = map[string]any{}
	}
	buildSA := triggerServiceAccountEmail(trigCfg, project)
	buildCfg := map[string]any{
		"steps": []any{
			map[string]any{"name": "gcr.io/cloud-builders/gcloud", "args": []any{"version"}},
		},
		"tags":           []any{"trigger-" + trig.TriggerID, "lab-trigger-run"},
		"serviceAccount": buildSA,
	}
	if filename, _ := extractTriggerFilename(trig.TriggerJSON); filename != "" {
		buildCfg["filename"] = filename
	}
	if len(body) > 0 {
		buildCfg["source"] = map[string]any{"repoSource": body}
	}
	raw, _ := json.Marshal(buildCfg)
	buildID := store.NewCbBuildID()
	name := buildName(project, "global", buildID)
	created, err := s.Store.CreateCbBuild(store.CbBuild{
		Name: name, ProjectID: project, Location: "global", BuildID: buildID,
		Status: "WORKING", StatusDetail: "trigger run (no webhook)", BuildJSON: string(raw),
		CreatorEmail: p.Email, SeedVisible: seedVisibleForPrincipal(p, buildCfg),
		LogURL: buildLogURL(r, name),
	})
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !created {
		gcperrors.WriteREST(w, http.StatusConflict, gcperrors.StatusAlreadyExists, "build already exists")
		return
	}
	b, _, _ := s.Store.GetCbBuild(name)
	buildObj := toBuildJSON(b)
	writeJSON(w, http.StatusOK, map[string]any{
		"name": "operations/" + buildID,
		"metadata": map[string]any{
			"@type": "type.googleapis.com/google.devtools.cloudbuild.v1.BuildOperationMetadata",
			"build": buildObj,
		},
		"done": false,
	})
	s.runSteps(r.Context(), b)
}

func extractTriggerFilename(triggerJSON string) (string, bool) {
	var cfg map[string]any
	if err := json.Unmarshal([]byte(triggerJSON), &cfg); err != nil {
		return "", false
	}
	if f, ok := cfg["filename"].(string); ok && f != "" {
		return f, true
	}
	return "", false
}

// requireTriggerServiceAccountActAs gates trigger create/:run on iam.serviceAccounts.actAs
// for the trigger serviceAccount (default Compute Engine SA when omitted).
func (s *Service) requireTriggerServiceAccountActAs(w http.ResponseWriter, p authn.Principal, project string, cfg map[string]any) bool {
	email := triggerServiceAccountEmail(cfg, project)
	return restlab.RequireServiceAccountActAs(w, s.Authz, s.Store, p, email)
}

func triggerServiceAccountEmail(cfg map[string]any, project string) string {
	email := ""
	if cfg != nil {
		email = serviceAccountEmail(stringField(cfg["serviceAccount"]))
	}
	if email == "" {
		return labtoken.DefaultComputeSAEmail(project)
	}
	return email
}

func (s *Service) deleteTrigger(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	if location == "" {
		location = DefaultLocation
	}
	id, _ := splitColonAction(r.PathValue("trigger"))
	if err := s.require(p, "cloudbuild.triggers.delete", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	ok, err := s.Store.DeleteCbTrigger(triggerName(project, location, id))
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Trigger not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

func seedVisibleForPrincipal(p authn.Principal, body map[string]any) bool {
	// Stored for lab operators / seed tagging only. list/get use IAM like real GCP.
	if p.IsRoot {
		return true
	}
	return bodyHasSeedHistoryTag(body)
}

func bodyHasSeedHistoryTag(body map[string]any) bool {
	if body == nil {
		return false
	}
	for _, tag := range stringList(body["tags"]) {
		if tag == "noctaxris-seed-history" {
			return true
		}
	}
	return false
}

func toBuildJSON(b store.CbBuild) map[string]any {
	var cfg map[string]any
	_ = json.Unmarshal([]byte(b.BuildJSON), &cfg)
	if cfg == nil {
		cfg = map[string]any{}
	}
	out := map[string]any{}
	for k, v := range cfg {
		out[k] = v
	}
	out["id"] = b.BuildID
	out["name"] = b.Name
	out["projectId"] = b.ProjectID
	out["status"] = b.Status
	out["statusDetail"] = b.StatusDetail
	out["createTime"] = b.CreateTime
	out["startTime"] = b.StartTime
	if b.FinishTime != "" {
		out["finishTime"] = b.FinishTime
	}
	out["logUrl"] = b.LogURL
	projectNumber := b.ProjectNumber
	if projectNumber == "" || projectNumber == "0" {
		projectNumber = store.LabProjectNumber(b.ProjectID)
	}
	out["projectNumber"] = projectNumber
	return out
}

func toTriggerJSON(t store.CbTrigger) map[string]any {
	var cfg map[string]any
	_ = json.Unmarshal([]byte(t.TriggerJSON), &cfg)
	if cfg == nil {
		cfg = map[string]any{}
	}
	cfg["id"] = t.TriggerID
	cfg["name"] = t.TriggerID
	cfg["resourceName"] = t.Name
	cfg["createTime"] = t.CreatedAt
	return cfg
}

// TriggerResourceJSON exports Cloud Build trigger JSON for the shared regional list mux.
func TriggerResourceJSON(t store.CbTrigger) map[string]any {
	return toTriggerJSON(t)
}

// MayListTriggers reports whether p may list Cloud Build triggers in project.
func (s *Service) MayListTriggers(p authn.Principal, projectID string) bool {
	return s.require(p, "cloudbuild.triggers.list", projectID) == nil
}

// requireWorkerPoolUse enforces cloudbuild.workerpools.use on the pool host
// project when options.pool.name is set. RetryBuild copies the original request,
// so pooled retries use the same check as createBuild. Missing pool is fail closed.
func cloudBuildRequireWorkerPool() bool {
	v := strings.TrimSpace(os.Getenv("NOCTAXRIS_GCP_CLOUDBUILD_REQUIRE_POOL"))
	return v == "1" || strings.EqualFold(v, "true")
}

func (s *Service) requireWorkerPoolUse(w http.ResponseWriter, p authn.Principal, body map[string]any) bool {
	poolName := workerPoolNameFromBuild(body)
	if poolName == "" {
		if cloudBuildRequireWorkerPool() {
			gcperrors.WriteREST(w, http.StatusBadRequest, gcperrors.StatusFailedPrecondition, "a worker pool is required for builds")
			return false
		}
		return true
	}
	pool, ok, err := s.Store.GetCbWorkerPool(poolName)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return false
	}
	if !ok {
		gcperrors.WriteREST(w, http.StatusBadRequest, gcperrors.StatusFailedPrecondition, "worker pool not found")
		return false
	}
	if _, pok, err := s.Store.GetProject(pool.ProjectID); err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return false
	} else if !pok {
		gcperrors.WriteREST(w, http.StatusBadRequest, gcperrors.StatusFailedPrecondition, "worker pool host project not found")
		return false
	}
	if err := s.require(p, "cloudbuild.workerpools.use", pool.ProjectID); err != nil {
		writeAuthzErr(w, err)
		return false
	}
	return true
}

// requireBuildServiceAccountActAs enforces iam.serviceAccounts.actAs on the
// build identity. An omitted serviceAccount resolves to the default Compute
// Engine SA (same email nested steps mint) and is gated the same way.
func (s *Service) requireBuildServiceAccountActAs(w http.ResponseWriter, p authn.Principal, project string, body map[string]any) bool {
	email := serviceAccountEmail(stringField(body["serviceAccount"]))
	if email == "" {
		email = labtoken.DefaultComputeSAEmail(project)
	}
	return restlab.RequireServiceAccountActAs(w, s.Authz, s.Store, p, email)
}

func workerPoolNameFromBuild(body map[string]any) string {
	opts, _ := body["options"].(map[string]any)
	if opts == nil {
		return ""
	}
	pool, _ := opts["pool"].(map[string]any)
	if pool == nil {
		return ""
	}
	name, _ := pool["name"].(string)
	return strings.TrimSpace(name)
}

func workerPoolJSON(p store.CbWorkerPool) map[string]any {
	var cfg, ann map[string]any
	_ = json.Unmarshal([]byte(p.ConfigJSON), &cfg)
	_ = json.Unmarshal([]byte(p.AnnotationsJSON), &ann)
	if cfg == nil {
		cfg = map[string]any{}
	}
	out := map[string]any{
		"name":       p.Name,
		"state":      "RUNNING",
		"createTime": p.CreatedAt,
	}
	if ann != nil {
		out["annotations"] = ann
	}
	for k, v := range cfg {
		if k == "name" || k == "annotations" || k == "workerPoolId" {
			continue
		}
		out[k] = v
	}
	return out
}

func (s *Service) createWorkerPool(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	if err := s.require(p, "cloudbuild.workerpools.create", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	if _, ok, err := s.Store.GetProject(project); err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	} else if !ok {
		gcperrors.WriteREST(w, http.StatusBadRequest, gcperrors.StatusFailedPrecondition, "project not found")
		return
	}
	poolID := r.URL.Query().Get("workerPoolId")
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body == nil {
		body = map[string]any{}
	}
	if poolID == "" {
		poolID, _ = body["workerPoolId"].(string)
	}
	if poolID == "" {
		gcperrors.InvalidArgument(w, "workerPoolId is required")
		return
	}
	ann := body["annotations"]
	if ann == nil {
		ann = map[string]any{"NO_PUBLIC_EGRESS": "true"}
	}
	annRaw, _ := json.Marshal(ann)
	cfgRaw, _ := json.Marshal(body)
	wp, created, err := s.Store.CreateCbWorkerPool(store.CbWorkerPool{
		ProjectID: project, Location: location, PoolID: poolID,
		AnnotationsJSON: string(annRaw), ConfigJSON: string(cfgRaw),
	})
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !created {
		gcperrors.WriteREST(w, http.StatusConflict, gcperrors.StatusAlreadyExists, "worker pool already exists")
		return
	}
	writeJSON(w, http.StatusOK, workerPoolJSON(*wp))
}

func (s *Service) listWorkerPools(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	if err := s.require(p, "cloudbuild.workerpools.list", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	list, err := s.Store.ListCbWorkerPools(project, r.PathValue("location"))
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	items := make([]map[string]any, 0, len(list))
	for i := range list {
		items = append(items, workerPoolJSON(list[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"workerPools": items})
}

func (s *Service) getWorkerPool(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	poolID := r.PathValue("pool")
	name := fmt.Sprintf("projects/%s/locations/%s/workerPools/%s", project, location, poolID)
	wp, ok, err := s.Store.GetCbWorkerPool(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "worker pool not found")
		return
	}
	if err := s.require(p, "cloudbuild.workerpools.get", wp.ProjectID); err != nil {
		writeAuthzErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, workerPoolJSON(*wp))
}

func ensureStepStatus(steps any, status string) any {
	list, ok := steps.([]any)
	if !ok || len(list) == 0 {
		return steps
	}
	out := make([]any, 0, len(list))
	for _, step := range list {
		sm, ok := step.(map[string]any)
		if !ok {
			out = append(out, step)
			continue
		}
		if _, has := sm["status"]; !has {
			sm["status"] = status
		}
		out = append(out, sm)
	}
	return out
}
