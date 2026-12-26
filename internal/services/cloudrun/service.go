package cloudrun

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/compute"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/gcperrors"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/labtoken"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/restlab"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

// DefaultLocation is the lab default Cloud Run location.
const DefaultLocation = "us-central1"

// Service serves Cloud Run Admin API v2 REST (lab subset).
// Invoker defaults to compute.MockInvoker; nested hooks activate when
// NOCTAXRIS_GCP_DOCKER_HOST is set (still no host docker.sock).
// Engine, when enabled, runs long-lived nested HTTP containers for services
// that have an image and no labResponseBody.
type Service struct {
	Store   *store.Store
	Authz   *authz.Evaluator
	Invoker compute.Invoker
	Engine  NestedRunner
}

func (s *Service) invoker() compute.Invoker {
	if s.Invoker != nil {
		return s.Invoker
	}
	return compute.NewInvokerFromEnv()
}

type principalFunc func(*http.Request) (authn.Principal, bool)

// Mount registers Cloud Run v2 REST routes.
// Colon methods (:invoke, :getIamPolicy, :setIamPolicy) are parsed from the path segment.
func (s *Service) Mount(mux *http.ServeMux, principalFrom principalFunc) {
	mux.HandleFunc("GET /v2/projects/{project}/locations", s.wrap(principalFrom, s.listLocations))
	mux.HandleFunc("GET /v2/projects/{project}/locations/{location}", s.wrap(principalFrom, s.getLocation))
	mux.HandleFunc("GET /v2/projects/{project}/locations/{location}/operations", s.wrap(principalFrom, s.listOperations))
	mux.HandleFunc("GET /v2/projects/{project}/locations/{location}/operations/{operation}", s.wrap(principalFrom, s.getOperation))
	mux.HandleFunc("GET /v2/projects/{project}/locations/{location}/services", s.wrap(principalFrom, s.listServices))
	mux.HandleFunc("POST /v2/projects/{project}/locations/{location}/services", s.wrap(principalFrom, s.createService))
	mux.HandleFunc("GET /v2/projects/{project}/locations/{location}/services/{service}", s.wrapOptional(principalFrom, s.getOrInvoke))
	mux.HandleFunc("POST /v2/projects/{project}/locations/{location}/services/{service}", s.wrapOptional(principalFrom, s.getOrInvoke))
	mux.HandleFunc("PATCH /v2/projects/{project}/locations/{location}/services/{service}", s.wrap(principalFrom, s.patchService))
	mux.HandleFunc("DELETE /v2/projects/{project}/locations/{location}/services/{service}", s.wrap(principalFrom, s.deleteService))
	mux.HandleFunc("GET /v2/projects/{project}/locations/{location}/services/{service}/revisions", s.wrap(principalFrom, s.listRevisions))
	mux.HandleFunc("GET /v2/projects/{project}/locations/{location}/services/{service}/revisions/{revision}", s.wrap(principalFrom, s.getRevision))
	// Cloud Run v1 REST IAM paths used by gcloud (for example
	// GET /v1/projects/{p}/locations/{l}/services/{s}:getIamPolicy).
	mux.HandleFunc("GET /v1/projects/{project}/locations/{location}/services/{service}", s.wrapOptional(principalFrom, s.getOrInvoke))
	mux.HandleFunc("POST /v1/projects/{project}/locations/{location}/services/{service}", s.wrapOptional(principalFrom, s.getOrInvoke))

	mux.HandleFunc("GET /v2/projects/{project}/locations/{location}/jobs", s.wrap(principalFrom, s.listJobs))
	mux.HandleFunc("POST /v2/projects/{project}/locations/{location}/jobs", s.wrap(principalFrom, s.createJob))
	mux.HandleFunc("GET /v2/projects/{project}/locations/{location}/jobs/{job}", s.wrap(principalFrom, s.getJob))
	mux.HandleFunc("PATCH /v2/projects/{project}/locations/{location}/jobs/{job}", s.wrap(principalFrom, s.patchJob))
	mux.HandleFunc("DELETE /v2/projects/{project}/locations/{location}/jobs/{job}", s.wrap(principalFrom, s.deleteJob))

	// Keep unrecognized Cloud Run v2 resource paths on the Cloud Run JSON error
	// surface instead of falling through to the shared /v2 Docker registry route.
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPatch, http.MethodDelete, http.MethodPut} {
		mux.HandleFunc(method+" /v2/projects", s.wrap(principalFrom, s.cloudRunNotFound))
		mux.HandleFunc(method+" /v2/projects/{project}", s.wrap(principalFrom, s.cloudRunNotFound))
		mux.HandleFunc(method+" /v2/projects/{project}/{rest...}", s.wrap(principalFrom, s.cloudRunNotFound))
		mux.HandleFunc(method+" /v2/projects/{project}/locations/{location}/{rest...}", s.wrap(principalFrom, s.cloudRunNotFound))
	}

	s.mountKnative(mux, principalFrom)
	s.mountRunProxy(mux, principalFrom)
}

func (s *Service) cloudRunLocations() []string {
	return []string{"us-central1", "us-east1", "us-west1", "europe-west1", "asia-east1", "asia-northeast1"}
}

func (s *Service) listLocations(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	if err := s.require(p, "run.services.list", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	items := make([]map[string]any, 0, 6)
	for _, location := range s.cloudRunLocations() {
		items = append(items, map[string]any{
			"name":        fmt.Sprintf("projects/%s/locations/%s", project, location),
			"locationId":  location,
			"displayName": location,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"locations": items})
}

func (s *Service) getLocation(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	if err := s.require(p, "run.services.get", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	for _, candidate := range s.cloudRunLocations() {
		if candidate == location {
			writeJSON(w, http.StatusOK, map[string]any{
				"name":        fmt.Sprintf("projects/%s/locations/%s", project, location),
				"locationId":  location,
				"displayName": location,
			})
			return
		}
	}
	gcperrors.NotFound(w, "Requested entity was not found.")
}

func (s *Service) cloudRunNotFound(w http.ResponseWriter, _ *http.Request, _ authn.Principal) {
	gcperrors.NotFound(w, "Requested entity was not found.")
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

func (s *Service) wrapOptional(principalFrom principalFunc, h handlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := principalFrom(r)
		if !ok {
			p = authn.Principal{}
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

// requireAny allows when any listed resource (or its project parent chain) grants permission.
func (s *Service) requireAny(p authn.Principal, permission string, resources ...string) error {
	ok, err := s.Authz.EvaluateAny(p.Email, p.IsRoot, permission, resources...)
	if err != nil {
		return err
	}
	if !ok {
		return errDenied
	}
	return nil
}

// requireInvoke allows the caller, or an allUsers binding, to hold run.routes.invoke
// on the service or the project. An authenticated caller who lacks the permission
// still succeeds when allUsers has it. When invokerIamDisabled is set on the service,
// invoke is allowed without a run.routes.invoke check.
func (s *Service) requireInvoke(p authn.Principal, name, project string, invokerIamDisabled bool) error {
	if invokerIamDisabled {
		return nil
	}
	resources := []string{name, "projects/" + project}
	hasP := p.Email != "" || p.IsRoot
	ok, err := s.Authz.AllowPrincipalOrAllUsers(p.Email, p.IsRoot, hasP, "run.routes.invoke", resources...)
	if err != nil {
		return err
	}
	if ok {
		return nil
	}
	if hasP {
		ok, err = s.Authz.EvaluateAllUsersAny("run.routes.invoke", resources...)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
	}
	return errDenied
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

func serviceName(project, location, id string) string {
	return fmt.Sprintf("projects/%s/locations/%s/services/%s", project, location, id)
}

func jobName(project, location, id string) string {
	return fmt.Sprintf("projects/%s/locations/%s/jobs/%s", project, location, id)
}

// runTemplateServiceAccountEmail returns the runtime SA from a Run template,
// defaulting to the project Compute Engine SA when omitted.
func runTemplateServiceAccountEmail(template map[string]any, project string) string {
	email := ""
	if template != nil {
		if v, _ := template["serviceAccount"].(string); strings.TrimSpace(v) != "" {
			email = strings.TrimSpace(v)
		} else if v, _ := template["serviceAccountName"].(string); strings.TrimSpace(v) != "" {
			email = strings.TrimSpace(v)
		}
	}
	const marker = "/serviceAccounts/"
	if i := strings.LastIndex(email, marker); i >= 0 {
		email = strings.TrimSpace(email[i+len(marker):])
	}
	if email == "" {
		return labtoken.DefaultComputeSAEmail(project)
	}
	return email
}

const invokerIAMDisabledAnnotation = "run.googleapis.com/invoker-iam-disabled"

func invokerIamDisabledFromService(body, template map[string]any) (value bool, set bool) {
	if body != nil {
		if v, ok := body["invokerIamDisabled"].(bool); ok {
			return v, true
		}
	}
	if template != nil {
		meta, _ := template["metadata"].(map[string]any)
		ann, _ := meta["annotations"].(map[string]any)
		if raw, ok := ann[invokerIAMDisabledAnnotation]; ok {
			switch v := raw.(type) {
			case string:
				return strings.EqualFold(strings.TrimSpace(v), "true"), true
			case bool:
				return v, true
			}
		}
	}
	return false, false
}

func (s *Service) createService(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	if err := s.require(p, "run.services.create", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	if !restlab.RequireProjectAPIGates(w, s.Store, p, project, "run.googleapis.com") {
		return
	}
	serviceID := r.URL.Query().Get("serviceId")
	if serviceID == "" {
		gcperrors.InvalidArgument(w, "serviceId is required")
		return
	}
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body == nil {
		body = map[string]any{}
	}
	template, _ := body["template"].(map[string]any)
	if template == nil {
		template = map[string]any{}
	}
	saEmail := runTemplateServiceAccountEmail(template, project)
	if strings.EqualFold(strings.TrimSpace(saEmail), strings.TrimSpace(labtoken.DefaultComputeSAEmail(project))) {
		_ = s.Store.EnsureServiceAccount(project, saEmail, "Compute Engine default service account")
	}
	if !restlab.RequireServiceAccountActAs(w, s.Authz, s.Store, p, saEmail) {
		return
	}
	tplRaw, _ := json.Marshal(template)
	if !s.admitTemplate(w, project, string(tplRaw)) {
		return
	}
	labBody := labResponseFromTemplate(template)
	trafficJSON := ""
	if t, ok := body["traffic"]; ok {
		raw, _ := json.Marshal(t)
		trafficJSON = string(raw)
	}
	name := serviceName(project, location, serviceID)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	invokerIAM, _ := invokerIamDisabledFromService(body, template)
	svc := store.RunService{
		Name:               name,
		ProjectID:          project,
		Location:           location,
		ServiceID:          serviceID,
		TemplateJSON:       string(tplRaw),
		LabResponseBody:    labBody,
		TrafficJSON:        trafficJSON,
		InvokerIamDisabled: invokerIAM,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	created, err := s.Store.CreateRunService(svc)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !created {
		gcperrors.WriteREST(w, http.StatusConflict, gcperrors.StatusAlreadyExists, "service already exists")
		return
	}
	out, ok, err := s.Store.GetRunService(name)
	if err != nil || !ok {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, "created service missing")
		return
	}
	out, err = s.reconcileNested(r.Context(), out)
	if err != nil {
		s.writeNestedFailure(w, err, name)
		return
	}
	writeDoneOperation(w, project, location, "create-"+serviceID, toServiceJSON(out))
}

func (s *Service) getOrInvoke(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	seg := r.PathValue("service")
	id, action := splitAction(seg)
	switch action {
	case "invoke":
		s.invoke(w, r, p, project, location, id)
		return
	case "getIamPolicy":
		s.getIamPolicy(w, r, p, project, location, id)
		return
	case "setIamPolicy":
		s.setIamPolicy(w, r, p, project, location, id)
		return
	case "testIamPermissions":
		s.serviceTestIamPermissions(w, r, p, project, location, id)
		return
	}
	if r.Method != http.MethodGet {
		gcperrors.NotFound(w, "unknown Cloud Run method")
		return
	}
	if err := s.require(p, "run.services.get", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	name := serviceName(project, location, id)
	svc, ok, err := s.Store.GetRunService(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Service not found")
		return
	}
	writeJSON(w, http.StatusOK, toServiceJSONWithHost(svc, r.Host))
}

func (s *Service) listServices(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	if err := s.require(p, "run.services.list", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	list, err := s.Store.ListRunServices(project, location)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	items := make([]map[string]any, 0, len(list))
	for _, svc := range list {
		items = append(items, toServiceJSONWithHost(svc, r.Host))
	}
	writeJSON(w, http.StatusOK, map[string]any{"services": items})
}

func (s *Service) patchService(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	id, _ := splitAction(r.PathValue("service"))
	if err := s.require(p, "run.services.update", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	template, _ := body["template"].(map[string]any)
	tplRaw := ""
	labBody := ""
	if template != nil {
		if !restlab.RequireServiceAccountActAs(w, s.Authz, s.Store, p, runTemplateServiceAccountEmail(template, project)) {
			return
		}
		b, _ := json.Marshal(template)
		tplRaw = string(b)
		if !s.admitTemplate(w, project, tplRaw) {
			return
		}
		labBody = labResponseFromTemplate(template)
	}
	trafficJSON := ""
	if t, ok := body["traffic"]; ok {
		raw, _ := json.Marshal(t)
		trafficJSON = string(raw)
	}
	name := serviceName(project, location, id)
	invokerPatch := (*bool)(nil)
	if v, ok := invokerIamDisabledFromService(body, template); ok {
		invokerPatch = &v
	}
	if tplRaw == "" && labBody == "" && trafficJSON != "" {
		svc, ok, err := s.Store.SetRunServiceTraffic(name, trafficJSON)
		if err != nil {
			gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
			return
		}
		if !ok {
			gcperrors.NotFound(w, "Service not found")
			return
		}
		writeDoneOperation(w, project, location, "update-"+id, toServiceJSON(svc))
		return
	}
	svc, ok, err := s.Store.UpdateRunService(name, tplRaw, labBody, trafficJSON, invokerPatch)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Service not found")
		return
	}
	svc, err = s.reconcileNested(r.Context(), svc)
	if err != nil {
		s.writeNestedFailure(w, err, "")
		return
	}
	writeDoneOperation(w, project, location, "update-"+id, toServiceJSON(svc))
}

func (s *Service) deleteService(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	id, _ := splitAction(r.PathValue("service"))
	if err := s.require(p, "run.services.delete", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	name := serviceName(project, location, id)
	ok, err := s.deleteServiceAndNested(r.Context(), name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Service not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

// deleteServiceAndNested deletes the service row and removes its nested container.
func (s *Service) deleteServiceAndNested(ctx context.Context, name string) (bool, error) {
	prior, found, err := s.Store.GetRunService(name)
	if err != nil {
		return false, err
	}
	ok, err := s.Store.DeleteRunService(name)
	if err != nil || !ok {
		return ok, err
	}
	if found {
		s.removeNested(ctx, prior)
	}
	return true, nil
}

func (s *Service) listRevisions(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	id, _ := splitAction(r.PathValue("service"))
	if err := s.require(p, "run.revisions.list", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	name := serviceName(project, location, id)
	svc, ok, err := s.Store.GetRunService(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Service not found")
		return
	}
	_ = svc
	revs, err := s.Store.ListRunRevisions(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	items := make([]map[string]any, 0, len(revs))
	for _, rev := range revs {
		items = append(items, revisionJSON(rev))
	}
	writeJSON(w, http.StatusOK, map[string]any{"revisions": items})
}

func (s *Service) serviceTestIamPermissions(w http.ResponseWriter, r *http.Request, p authn.Principal, project, location, id string) {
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
	for _, permission := range req.Permissions {
		if strings.ContainsAny(permission, "*?") || strings.TrimSpace(permission) == "" {
			gcperrors.InvalidArgument(w, "permissions must not contain wildcards or be empty")
			return
		}
	}
	name := serviceName(project, location, id)
	_, exists, err := s.Store.GetRunService(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !exists {
		writeJSON(w, http.StatusOK, map[string]any{"permissions": []string{}})
		return
	}
	granted, err := s.Authz.TestIamPermissionsAny(p.Email, p.IsRoot, []string{name, "projects/" + project}, req.Permissions)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if granted == nil {
		granted = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"permissions": granted})
}

func (s *Service) getIamPolicy(w http.ResponseWriter, r *http.Request, p authn.Principal, project, location, id string) {
	if err := s.require(p, "run.services.getIamPolicy", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	if err := restlab.ValidateOptionalJSONObject(r); err != nil {
		gcperrors.InvalidArgument(w, "invalid JSON body")
		return
	}
	name := serviceName(project, location, id)
	if _, ok, err := s.Store.GetRunService(name); err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	} else if !ok {
		gcperrors.NotFound(w, "Service not found")
		return
	}
	raw, found, err := s.Store.GetIAMPolicyJSON(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !found {
		writeJSON(w, http.StatusOK, authz.Policy{Etag: "ACAB", Bindings: []authz.Binding{}})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Service) setIamPolicy(w http.ResponseWriter, r *http.Request, p authn.Principal, project, location, id string) {
	if err := s.require(p, "run.services.setIamPolicy", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	name := serviceName(project, location, id)
	if _, ok, err := s.Store.GetRunService(name); err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	} else if !ok {
		gcperrors.NotFound(w, "Service not found")
		return
	}
	var req struct {
		Policy *authz.Policy `json:"policy"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		gcperrors.InvalidArgument(w, "invalid setIamPolicy body")
		return
	}
	if req.Policy == nil {
		gcperrors.InvalidArgument(w, "missing policy field")
		return
	}
	if err := s.Store.PutIAMPolicyJSON(name, *req.Policy); err != nil {
		if restlab.WritePolicyWriteError(w, err) {
			return
		}
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	restlab.WriteStoredPolicy(w, s.Store, name)
}

func (s *Service) createJob(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	if err := s.require(p, "run.jobs.create", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	if !restlab.RequireProjectAPIGates(w, s.Store, p, project, "run.googleapis.com") {
		return
	}
	jobID := r.URL.Query().Get("jobId")
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body == nil {
		body = map[string]any{}
	}
	if jobID == "" {
		if n, _ := body["name"].(string); n != "" {
			parts := strings.Split(n, "/")
			jobID = parts[len(parts)-1]
		}
	}
	if jobID == "" {
		gcperrors.InvalidArgument(w, "jobId is required")
		return
	}
	template, _ := body["template"].(map[string]any)
	if template == nil {
		template = map[string]any{}
	}
	if !restlab.RequireServiceAccountActAs(w, s.Authz, s.Store, p, runTemplateServiceAccountEmail(template, project)) {
		return
	}
	tplRaw, _ := json.Marshal(template)
	if !s.admitTemplate(w, project, string(tplRaw)) {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	name := jobName(project, location, jobID)
	created, err := s.Store.CreateRunJob(store.RunJob{
		Name: name, ProjectID: project, Location: location, JobID: jobID,
		TemplateJSON: string(tplRaw), CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !created {
		gcperrors.WriteREST(w, http.StatusConflict, gcperrors.StatusAlreadyExists, "job already exists")
		return
	}
	out, _, _ := s.Store.GetRunJob(name)
	writeJSON(w, http.StatusOK, toJobJSON(out))
}

func (s *Service) getJob(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	id, _ := splitAction(r.PathValue("job"))
	if err := s.require(p, "run.jobs.get", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	job, ok, err := s.Store.GetRunJob(jobName(project, location, id))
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
	if err := s.require(p, "run.jobs.list", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	list, err := s.Store.ListRunJobs(project, location)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	items := make([]map[string]any, 0, len(list))
	for _, job := range list {
		items = append(items, toJobJSON(job))
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": items})
}

func (s *Service) patchJob(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	id, _ := splitAction(r.PathValue("job"))
	if err := s.require(p, "run.jobs.update", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	tplRaw := ""
	if template, ok := body["template"].(map[string]any); ok {
		b, _ := json.Marshal(template)
		tplRaw = string(b)
		if !s.admitTemplate(w, project, tplRaw) {
			return
		}
	}
	job, ok, err := s.Store.UpdateRunJob(jobName(project, location, id), tplRaw)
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

func (s *Service) deleteJob(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	id, _ := splitAction(r.PathValue("job"))
	if err := s.require(p, "run.jobs.delete", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	ok, err := s.Store.DeleteRunJob(jobName(project, location, id))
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

func (s *Service) invoke(w http.ResponseWriter, r *http.Request, p authn.Principal, project, location, id string) {
	name := serviceName(project, location, id)
	svc, ok, err := s.Store.GetRunService(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Service not found")
		return
	}
	if err := s.requireInvoke(p, name, project, svc.InvokerIamDisabled); err != nil {
		writeAuthzErr(w, err)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	rec := map[string]any{
		"method":    r.Method,
		"path":      r.URL.Path,
		"query":     r.URL.RawQuery,
		"headers":   flattenHeaders(r.Header),
		"body":      string(body),
		"timestamp": time.Now().UTC().Format(time.RFC3339Nano),
	}
	raw, _ := json.Marshal(rec)
	_ = s.Store.RecordRunInvoke(name, string(raw))

	if s.invokeNested(w, r, svc, body) {
		return
	}

	env := envFromTemplateJSON(svc.TemplateJSON)
	respBody := []byte(svc.LabResponseBody)
	if len(respBody) == 0 {
		// Default invoke body must not echo template env (Invoker ≠ getter).
		defaultJSON, _ := json.Marshal(map[string]any{
			"ok":      true,
			"service": name,
		})
		respBody = defaultJSON
	}
	status := labStatusFromTemplate(svc.TemplateJSON, env)
	delay := labDelayFromTemplate(svc.TemplateJSON, env)
	inv := s.invoker()
	// Deterministic labResponseBody fixtures stay mock-only (no nested overwrite).
	if svc.LabResponseBody != "" {
		inv = compute.MockInvoker{}
	}
	result, err := inv.Invoke(r.Context(), compute.InvokeRequest{
		ServiceName:  name,
		Method:       r.Method,
		Path:         r.URL.Path,
		Query:        r.URL.RawQuery,
		Headers:      flattenHeaders(r.Header),
		Body:         body,
		StatusCode:   status,
		Delay:        delay,
		ResponseBody: respBody,
		Image:        imageFromTemplateJSON(svc.TemplateJSON),
		Env:          env,
	})
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	for k, v := range result.Headers {
		w.Header().Set(k, v)
	}
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	}
	code := result.StatusCode
	if code == 0 {
		code = http.StatusOK
	}
	w.WriteHeader(code)
	_, _ = w.Write(result.Body)
}

func toServiceJSONWithHost(svc store.RunService, host string) map[string]any {
	out := toServiceJSON(svc)
	if strings.TrimSpace(host) == "" {
		return out
	}
	raw, _ := out["uri"].(string)
	if raw == "" {
		return out
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return out
	}
	u.Scheme = "http"
	u.Host = host
	out["uri"] = u.String()
	return out
}

func toServiceJSON(svc store.RunService) map[string]any {
	var tpl any
	_ = json.Unmarshal([]byte(svc.TemplateJSON), &tpl)
	stripLabTemplateFields(tpl)
	var traffic any
	if svc.TrafficJSON != "" {
		_ = json.Unmarshal([]byte(svc.TrafficJSON), &traffic)
	}
	if traffic == nil {
		traffic = []any{}
	}
	ready := map[string]any{
		"type":    "Ready",
		"state":   "CONDITION_SUCCEEDED",
		"message": "Service is ready",
	}
	out := map[string]any{
		"name":                  svc.Name,
		"uid":                   svc.UID,
		"generation":            strconv.FormatInt(svc.Generation, 10),
		"createTime":            svc.CreatedAt,
		"updateTime":            svc.UpdatedAt,
		"uri":                   svc.URI,
		"latestReadyRevision":   svc.LatestRevision,
		"latestCreatedRevision": svc.LatestRevision,
		"observedGeneration":    strconv.FormatInt(svc.Generation, 10),
		"template":              tpl,
		"traffic":               traffic,
		"terminalCondition":     ready,
		"conditions":            []map[string]any{ready},
		"reconciling":           false,
	}
	if svc.InvokerIamDisabled {
		out["invokerIamDisabled"] = true
	}
	if tplMap, ok := tpl.(map[string]any); ok {
		if md, ok := tplMap["metadata"].(map[string]any); ok {
			if ann, ok := md["annotations"].(map[string]any); ok && len(ann) > 0 {
				out["annotations"] = ann
				if ingress, ok := ann["run.googleapis.com/ingress"].(string); ok {
					switch strings.ToLower(strings.TrimSpace(ingress)) {
					case "all":
						out["ingress"] = "INGRESS_TRAFFIC_ALL"
					case "internal":
						out["ingress"] = "INGRESS_TRAFFIC_INTERNAL_ONLY"
					case "internal-and-cloud-load-balancing":
						out["ingress"] = "INGRESS_TRAFFIC_INTERNAL_AND_LB"
					}
				}
			}
		}
	}
	return out
}

// writeDoneOperation returns a completed LRO so google_cloud_run_v2_service
// (OpAsync) does not treat the service resource name as an unfinished operation.
func writeDoneOperation(w http.ResponseWriter, project, location, opID string, response any) {
	typed := response
	if m, ok := response.(map[string]any); ok {
		copied := make(map[string]any, len(m)+1)
		for k, v := range m {
			copied[k] = v
		}
		copied["@type"] = serviceResponseType
		typed = copied
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"name":     fmt.Sprintf("projects/%s/locations/%s/operations/%s", project, location, opID),
		"done":     true,
		"response": typed,
	})
}

func toJobJSON(job store.RunJob) map[string]any {
	var tpl any
	_ = json.Unmarshal([]byte(job.TemplateJSON), &tpl)
	return map[string]any{
		"name":        job.Name,
		"uid":         job.UID,
		"generation":  strconv.FormatInt(job.Generation, 10),
		"createTime":  job.CreatedAt,
		"updateTime":  job.UpdatedAt,
		"template":    tpl,
		"reconciling": false,
	}
}

func labResponseFromTemplate(template map[string]any) string {
	if v, ok := template["labResponseBody"].(string); ok && v != "" {
		return v
	}
	env := envMapFromTemplate(template)
	if v, ok := env["RESPONSE_BODY"]; ok && v != "" {
		return v
	}
	return ""
}

func labStatusFromTemplate(templateJSON string, env map[string]string) int {
	var tpl map[string]any
	_ = json.Unmarshal([]byte(templateJSON), &tpl)
	if n, ok := asInt(tpl["labStatusCode"]); ok && n >= 100 && n <= 599 {
		return n
	}
	if v, ok := env["RESPONSE_STATUS"]; ok && v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 100 && n <= 599 {
			return n
		}
	}
	return http.StatusOK
}

func labDelayFromTemplate(templateJSON string, env map[string]string) time.Duration {
	var tpl map[string]any
	_ = json.Unmarshal([]byte(templateJSON), &tpl)
	ms := 0
	if n, ok := asInt(tpl["labDelayMs"]); ok && n > 0 {
		ms = n
	} else if v, ok := env["RESPONSE_DELAY_MS"]; ok && v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			ms = n
		}
	}
	if ms <= 0 {
		return 0
	}
	// Cap theatre delay so tests stay bounded.
	if ms > 5000 {
		ms = 5000
	}
	return time.Duration(ms) * time.Millisecond
}

func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	case int64:
		return int(n), true
	case json.Number:
		i, err := n.Int64()
		return int(i), err == nil
	case string:
		i, err := strconv.Atoi(n)
		return i, err == nil
	default:
		return 0, false
	}
}

func (s *Service) admitTemplate(w http.ResponseWriter, project, templateJSON string) bool {
	images := imagesFromTemplateJSON(templateJSON)
	if len(images) == 0 {
		return s.admitImage(w, project, "")
	}
	for _, image := range images {
		if !s.admitImage(w, project, image) {
			return false
		}
	}
	return true
}

func (s *Service) admitImage(w http.ResponseWriter, project, image string) bool {
	ok, err := s.Store.BinaryAuthzAllows(project, image)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return false
	}
	if !ok {
		gcperrors.PermissionDenied(w, "image not admitted by Binary Authorization policy")
		return false
	}
	return true
}

func imageFromTemplateJSON(templateJSON string) string {
	images := imagesFromTemplateJSON(templateJSON)
	if len(images) == 0 {
		return ""
	}
	return images[0]
}

func imagesFromTemplateJSON(templateJSON string) []string {
	var tpl map[string]any
	_ = json.Unmarshal([]byte(templateJSON), &tpl)
	out := containerImages(tpl)
	nested, _ := tpl["template"].(map[string]any)
	return append(out, containerImages(nested)...)
}

func containerImages(tpl map[string]any) []string {
	if tpl == nil {
		return nil
	}
	containers, _ := tpl["containers"].([]any)
	var out []string
	for _, c := range containers {
		cm, _ := c.(map[string]any)
		if img, _ := cm["image"].(string); img != "" {
			out = append(out, img)
		}
	}
	return out
}

func envFromTemplateJSON(templateJSON string) map[string]string {
	var tpl map[string]any
	_ = json.Unmarshal([]byte(templateJSON), &tpl)
	return envMapFromTemplate(tpl)
}

func envMapFromTemplate(template map[string]any) map[string]string {
	out := map[string]string{}
	containers, _ := template["containers"].([]any)
	for _, c := range containers {
		cm, _ := c.(map[string]any)
		envs, _ := cm["env"].([]any)
		for _, e := range envs {
			em, _ := e.(map[string]any)
			name, _ := em["name"].(string)
			val, _ := em["value"].(string)
			if name != "" {
				out[name] = val
			}
		}
	}
	return out
}

func containersFromTemplate(tpl any) any {
	m, _ := tpl.(map[string]any)
	if m == nil {
		return []any{}
	}
	if c, ok := m["containers"]; ok {
		return c
	}
	return []any{}
}

func flattenHeaders(h http.Header) map[string]string {
	out := map[string]string{}
	for k, vals := range h {
		if strings.EqualFold(k, "Authorization") {
			continue
		}
		out[k] = strings.Join(vals, ",")
	}
	return out
}
