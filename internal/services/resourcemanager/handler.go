package resourcemanager

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/gcperrors"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/restlab"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/services/cloudasset"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

// PrincipalFunc extracts the authenticated principal from a request context.
type PrincipalFunc func(r *http.Request) (authn.Principal, bool)

// Handler serves Cloud Resource Manager v3 project REST methods.
type Handler struct {
	Store     *store.Store
	Authz     *authz.Evaluator
	Principal PrincipalFunc
}

// Mount registers CRM routes on mux.
func (h *Handler) Mount(mux *http.ServeMux) {
	mux.HandleFunc("GET /v3/projects", h.handleListProjects)
	// Prowler discovery.build("cloudresourcemanager","v1") lists GET /v1/projects.
	mux.HandleFunc("GET /v1/projects", h.handleListProjectsV1)
	// gcloud projects describe uses v1 GET /v1/projects/{projectId}. This path
	// also carries Cloud Asset v1 colon methods (:searchAllResources /
	// :batchGetAssetsHistory), dispatched below.
	mux.HandleFunc("GET /v1/projects/{project}", h.handleProjectV1Get)
	mux.HandleFunc("GET /v3/projects/{project}", h.handleGetProject)
	mux.HandleFunc("PATCH /v3/projects/{project}", h.handlePatchProject)
	mux.HandleFunc("POST /v3/projects/{project}", h.handleProjectPost)
	// SearchProjects: POST or GET /v3/projects:search - colon inside {projectsCol}.
	mux.HandleFunc("POST /v3/{projectsCol}", h.handleProjectsCollectionPost)
	mux.HandleFunc("GET /v3/projects:search", h.handleProjectsCollectionGet)
	// getAncestry theatre (v1): POST /v1/projects/{project}:getAncestry
	mux.HandleFunc("POST /v1/projects/{project}", h.handleProjectV1Post)

	// Organizations (seeded lab org) + folders CRUD lite.
	mux.HandleFunc("GET /v3/organizations/{organization}", h.handleGetOrganization)
	mux.HandleFunc("POST /v3/organizations/{organization}", h.handleOrganizationPost)
	mux.HandleFunc("GET /v3/folders", h.handleListFolders)
	mux.HandleFunc("POST /v3/folders", h.handleCreateFolder)
	// SearchFolders: GET /v3/folders:search — colon inside {foldersCol}.
	mux.HandleFunc("GET /v3/{foldersCol}", h.handleFoldersCollectionGet)
	mux.HandleFunc("GET /v3/folders/{folder}", h.handleGetFolder)
	mux.HandleFunc("PATCH /v3/folders/{folder}", h.handlePatchFolder)
	mux.HandleFunc("DELETE /v3/folders/{folder}", h.handleDeleteFolder)
	mux.HandleFunc("POST /v3/folders/{folder}", h.handleFolderPost)
	h.MountTags(mux)
}

func (h *Handler) principal(r *http.Request) (authn.Principal, bool) {
	if h.Principal != nil {
		return h.Principal(r)
	}
	return authn.Principal{}, false
}

func (h *Handler) require(w http.ResponseWriter, r *http.Request, permission, resource string) (authn.Principal, bool) {
	p, ok := h.principal(r)
	if !ok {
		gcperrors.Unauthenticated(w, "")
		return authn.Principal{}, false
	}
	allowed, err := h.Authz.Evaluate(p.Email, p.IsRoot, permission, resource)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return authn.Principal{}, false
	}
	if !allowed {
		gcperrors.PermissionDenied(w, "")
		return authn.Principal{}, false
	}
	return p, true
}

func (h *Handler) handleListProjects(w http.ResponseWriter, r *http.Request) {
	parent := strings.TrimSpace(r.URL.Query().Get("parent"))
	p, ok := h.principal(r)
	if !ok {
		gcperrors.Unauthenticated(w, "")
		return
	}
	if parent != "" {
		if _, ok := h.require(w, r, "resourcemanager.projects.list", parent); !ok {
			return
		}
	}
	list, err := h.Store.ListProjects()
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	list = projectsVisibleUnderParent(parent, list)
	list, err = filterVisibleProjects(h.Authz, p, list)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	list, err = filterProjectsByQuery(list, r.URL.Query().Get("filter"))
	if err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	offset, limit, perr := restlab.ParsePageParams(r, 50, 1000)
	if perr != nil {
		gcperrors.InvalidArgument(w, perr.Error())
		return
	}
	projects := make([]map[string]any, 0, len(list))
	for _, p := range list {
		projects = append(projects, projectJSON(p))
	}
	page, next := restlab.PageSlice(projects, offset, limit)
	out := map[string]any{"projects": page}
	if next != "" {
		out["nextPageToken"] = next
	}
	writeJSON(w, http.StatusOK, out)
}

func filterProjectsByQuery(list []store.Project, filter string) ([]store.Project, error) {
	filter = strings.TrimSpace(filter)
	if filter == "" {
		return list, nil
	}
	for _, term := range strings.Fields(filter) {
		if strings.EqualFold(term, "AND") {
			continue
		}
		idx := strings.IndexAny(term, ":=")
		if idx <= 0 || idx == len(term)-1 {
			return nil, fmt.Errorf("Invalid filter expression %q", term)
		}
		rawKey := term[:idx]
		key := strings.ToLower(strings.TrimSpace(rawKey))
		value := strings.Trim(strings.TrimSpace(term[idx+1:]), `"`)
		if value == "" {
			return nil, fmt.Errorf("Invalid filter expression %q", term)
		}
		out := make([]store.Project, 0, len(list))
		for _, project := range list {
			match := false
			switch key {
			case "id", "projectid", "project_id":
				match = project.ID == value
			case "name":
				match = project.ID == strings.TrimPrefix(value, "projects/")
			case "displayname", "display_name":
				match = strings.Contains(strings.ToLower(project.DisplayName), strings.ToLower(value))
			case "state", "lifecyclestate", "lifecycle_state":
				state := project.State
				if state == "" {
					state = "ACTIVE"
				}
				match = strings.EqualFold(state, value)
			case "parent":
				match = project.Parent == value
			default:
				if strings.HasPrefix(key, "labels.") {
					labelKey := strings.TrimPrefix(rawKey, "labels.")
					var labels map[string]string
					_ = json.Unmarshal([]byte(project.LabelsJSON), &labels)
					match = labels[labelKey] == value
				} else {
					return nil, fmt.Errorf("Invalid filter field %q", key)
				}
			}
			if match {
				out = append(out, project)
			}
		}
		list = out
	}
	return list, nil
}

func filterVisibleProjects(eval *authz.Evaluator, p authn.Principal, list []store.Project) ([]store.Project, error) {
	if p.IsRoot || eval == nil {
		return list, nil
	}
	out := make([]store.Project, 0, len(list))
	for _, project := range list {
		allowed, err := eval.Evaluate(p.Email, p.IsRoot, "resourcemanager.projects.get", "projects/"+project.ID)
		if err != nil {
			return nil, err
		}
		if !allowed {
			allowed, err = eval.Evaluate(p.Email, p.IsRoot, "resourcemanager.projects.list", "projects/"+project.ID)
			if err != nil {
				return nil, err
			}
		}
		if allowed {
			out = append(out, project)
		}
	}
	return out, nil
}

func projectsVisibleUnderParent(parent string, list []store.Project) []store.Project {
	parent = strings.TrimSpace(parent)
	if parent == "" {
		return list
	}
	out := make([]store.Project, 0, len(list))
	for _, project := range list {
		if project.Parent == parent || parent == "projects/"+project.ID {
			out = append(out, project)
		}
	}
	return out
}

func (h *Handler) handleListProjectsV1(w http.ResponseWriter, r *http.Request) {
	parent := strings.TrimSpace(r.URL.Query().Get("parent"))
	p, ok := h.principal(r)
	if !ok {
		gcperrors.Unauthenticated(w, "")
		return
	}
	if parent != "" {
		if _, ok := h.require(w, r, "resourcemanager.projects.list", parent); !ok {
			return
		}
	}
	list, err := h.Store.ListProjects()
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	list = projectsVisibleUnderParent(parent, list)
	list, err = filterVisibleProjects(h.Authz, p, list)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	list, err = filterProjectsByQuery(list, r.URL.Query().Get("filter"))
	if err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	offset, limit, perr := restlab.ParsePageParams(r, 50, 1000)
	if perr != nil {
		gcperrors.InvalidArgument(w, perr.Error())
		return
	}
	projects := make([]map[string]any, 0, len(list))
	for _, p := range list {
		projects = append(projects, projectJSONV1(p))
	}
	page, next := restlab.PageSlice(projects, offset, limit)
	out := map[string]any{"projects": page}
	if next != "" {
		out["nextPageToken"] = next
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) handleProjectsCollectionGet(w http.ResponseWriter, r *http.Request) {
	h.searchProjects(w, r, r.URL.Query().Get("query"))
}

func (h *Handler) handleProjectsCollectionPost(w http.ResponseWriter, r *http.Request) {
	col, action := splitColonAction(r.PathValue("projectsCol"))
	if col != "projects" {
		gcperrors.InvalidArgument(w, "expected projects or projects:search")
		return
	}
	if action == "" {
		h.handleCreateProject(w, r)
		return
	}
	if action != "search" {
		gcperrors.InvalidArgument(w, "expected projects:search")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		gcperrors.InvalidArgument(w, "unable to read body")
		return
	}
	var req struct {
		Query string `json:"query"`
	}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			gcperrors.InvalidArgument(w, "invalid JSON body")
			return
		}
	}
	// Also accept query= as a URL param (gcloud convenience).
	if req.Query == "" {
		req.Query = r.URL.Query().Get("query")
	}
	h.searchProjects(w, r, req.Query)
}

func (h *Handler) searchProjects(w http.ResponseWriter, r *http.Request, query string) {
	p, ok := h.principal(r)
	if !ok {
		gcperrors.Unauthenticated(w, "")
		return
	}
	list, err := h.Store.SearchProjects(query)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	list, err = filterVisibleProjects(h.Authz, p, list)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	offset, limit, perr := restlab.ParsePageParams(r, 50, 1000)
	if perr != nil {
		gcperrors.InvalidArgument(w, perr.Error())
		return
	}
	projects := make([]map[string]any, 0, len(list))
	for _, p := range list {
		projects = append(projects, projectJSON(p))
	}
	page, next := restlab.PageSlice(projects, offset, limit)
	out := map[string]any{"projects": page}
	if next != "" {
		out["nextPageToken"] = next
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	parent := store.ActiveOrganizationName()
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		gcperrors.InvalidArgument(w, "unable to read body")
		return
	}
	var req struct {
		ProjectID   string `json:"projectId"`
		DisplayName string `json:"displayName"`
		Parent      string `json:"parent"`
	}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			gcperrors.InvalidArgument(w, "invalid JSON body")
			return
		}
	}
	if req.ProjectID == "" {
		req.ProjectID = r.URL.Query().Get("projectId")
	}
	req.Parent = strings.TrimSpace(req.Parent)
	if req.Parent != "" {
		parent = req.Parent
	}
	if _, ok := h.require(w, r, "resourcemanager.projects.create", parent); !ok {
		return
	}
	if strings.TrimSpace(req.ProjectID) == "" {
		gcperrors.InvalidArgument(w, "projectId is required")
		return
	}
	created, ok, err := h.Store.CreateProject(store.Project{
		ID: req.ProjectID, DisplayName: req.DisplayName, State: "ACTIVE", Parent: parent,
	})
	if err != nil {
		if strings.Contains(err.Error(), "project id required") {
			gcperrors.InvalidArgument(w, err.Error())
			return
		}
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.WriteREST(w, http.StatusConflict, gcperrors.StatusAlreadyExists, "project already exists")
		return
	}
	writeJSON(w, http.StatusOK, projectJSON(created))
}

func (h *Handler) handleProjectV1Get(w http.ResponseWriter, r *http.Request) {
	raw := r.PathValue("project")
	projectID, action := splitColonAction(raw)
	if projectID == "" {
		gcperrors.InvalidArgument(w, "invalid project name")
		return
	}
	if action != "" {
		p, ok := h.principal(r)
		if !ok {
			gcperrors.Unauthenticated(w, "")
			return
		}
		cloudasset.HandleProjectGET(w, r, h.Store, h.Authz, projectID, action, p)
		return
	}
	resource := "projects/" + projectID
	if _, ok := h.require(w, r, "resourcemanager.projects.get", resource); !ok {
		return
	}
	p, ok, err := h.Store.GetProject(projectID)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Requested entity was not found.")
		return
	}
	writeJSON(w, http.StatusOK, projectJSONV1(p))
}

func (h *Handler) handleGetProject(w http.ResponseWriter, r *http.Request) {
	projectID := r.PathValue("project")
	if projectID == "" || strings.Contains(projectID, ":") {
		gcperrors.InvalidArgument(w, "invalid project name")
		return
	}
	resource := "projects/" + projectID
	if _, ok := h.require(w, r, "resourcemanager.projects.get", resource); !ok {
		return
	}
	p, ok, err := h.Store.GetProject(projectID)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Requested entity was not found.")
		return
	}
	writeJSON(w, http.StatusOK, projectJSON(p))
}

func (h *Handler) handlePatchProject(w http.ResponseWriter, r *http.Request) {
	projectID := r.PathValue("project")
	if projectID == "" || strings.Contains(projectID, ":") {
		gcperrors.InvalidArgument(w, "invalid project name")
		return
	}
	resource := "projects/" + projectID
	if _, ok := h.require(w, r, "resourcemanager.projects.update", resource); !ok {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		gcperrors.InvalidArgument(w, "unable to read body")
		return
	}
	var req struct {
		DisplayName string            `json:"displayName"`
		Labels      map[string]string `json:"labels"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		gcperrors.InvalidArgument(w, "invalid JSON body")
		return
	}
	mask := r.URL.Query().Get("updateMask")
	setDisplay := mask == "" || fieldMaskIncludes(mask, "displayName") || fieldMaskIncludes(mask, "display_name")
	setLabels := mask == "" && req.Labels != nil || fieldMaskIncludes(mask, "labels")
	if mask != "" && !setDisplay && !setLabels {
		gcperrors.InvalidArgument(w, "updateMask must include displayName and/or labels")
		return
	}
	if mask == "" {
		// No mask: update displayName when present; labels when present.
		setDisplay = true
		setLabels = req.Labels != nil
	}
	labelsJSON := "{}"
	if req.Labels != nil {
		raw, _ := json.Marshal(req.Labels)
		labelsJSON = string(raw)
	}
	p, ok, err := h.Store.UpdateProject(projectID, req.DisplayName, labelsJSON, setDisplay, setLabels)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Requested entity was not found.")
		return
	}
	// Lab returns the Project synchronously (GCP returns an LRO Operation).
	writeJSON(w, http.StatusOK, projectJSON(p))
}

func (h *Handler) handleProjectPost(w http.ResponseWriter, r *http.Request) {
	raw := r.PathValue("project")
	projectID, action := splitColonAction(raw)
	if projectID == "" {
		gcperrors.InvalidArgument(w, "invalid project name")
		return
	}
	resource := "projects/" + projectID
	switch action {
	case "getIamPolicy":
		h.getIamPolicy(w, r, resource)
	case "setIamPolicy":
		h.setIamPolicy(w, r, resource)
	case "testIamPermissions":
		h.testIamPermissions(w, r, resource)
	default:
		gcperrors.InvalidArgument(w, "unknown method on project")
	}
}

func (h *Handler) handleProjectV1Post(w http.ResponseWriter, r *http.Request) {
	raw := r.PathValue("project")
	projectID, action := splitColonAction(raw)
	if projectID == "" || action == "" {
		gcperrors.InvalidArgument(w, "expected projects/{project}:getAncestry or :exportAssets")
		return
	}
	resource := "projects/" + projectID
	switch action {
	case "getIamPolicy":
		h.getIamPolicy(w, r, resource)
		return
	case "setIamPolicy":
		h.setIamPolicy(w, r, resource)
		return
	case "testIamPermissions":
		h.testIamPermissions(w, r, resource)
		return
	}
	if action == "exportAssets" {
		p, ok := h.principal(r)
		if !ok {
			gcperrors.Unauthenticated(w, "")
			return
		}
		cloudasset.HandleProjectExport(w, r, h.Store, h.Authz, projectID, p)
		return
	}
	if action != "getAncestry" {
		gcperrors.InvalidArgument(w, "unknown v1 project method")
		return
	}
	if _, ok := h.require(w, r, "resourcemanager.projects.get", resource); !ok {
		return
	}
	p, ok, err := h.Store.GetProject(projectID)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Requested entity was not found.")
		return
	}
	ancestors, err := h.projectAncestors(p)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ancestor": ancestors})
}

// projectAncestors lists the project, then each stored parent up to an organization.
// An empty parent returns only the project.
func (h *Handler) projectAncestors(p store.Project) ([]map[string]any, error) {
	ancestors := []map[string]any{
		{
			"resourceId": map[string]any{
				"type": "project",
				"id":   p.ID,
			},
		},
	}
	cur := strings.TrimSpace(p.Parent)
	if cur == "" {
		return ancestors, nil
	}
	seen := map[string]struct{}{"projects/" + p.ID: {}}
	for depth := 0; depth < 32 && cur != ""; depth++ {
		if _, dup := seen[cur]; dup {
			break
		}
		typeName, id, ok := splitResourceParent(cur)
		if !ok {
			break
		}
		ancestors = append(ancestors, map[string]any{
			"resourceId": map[string]any{
				"type": typeName,
				"id":   id,
			},
		})
		seen[cur] = struct{}{}
		if strings.HasPrefix(cur, "organizations/") {
			break
		}
		next, ok, err := h.Store.CRMParent(cur)
		if err != nil {
			return nil, err
		}
		if !ok || next == "" {
			break
		}
		cur = next
	}
	return ancestors, nil
}

func (h *Handler) handleGetOrganization(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("organization")
	if orgID == "" || strings.Contains(orgID, ":") {
		gcperrors.InvalidArgument(w, "invalid organization name")
		return
	}
	resource := "organizations/" + orgID
	if _, ok := h.require(w, r, "resourcemanager.organizations.get", resource); !ok {
		return
	}
	o, ok, err := h.Store.GetOrganization(orgID)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Requested entity was not found.")
		return
	}
	writeJSON(w, http.StatusOK, organizationJSON(o))
}

func (h *Handler) handleOrganizationPost(w http.ResponseWriter, r *http.Request) {
	raw := r.PathValue("organization")
	orgID, action := splitColonAction(raw)
	if orgID == "" {
		gcperrors.InvalidArgument(w, "invalid organization name")
		return
	}
	resource := "organizations/" + orgID
	switch action {
	case "getIamPolicy":
		h.getResourceIamPolicy(w, r, resource, "resourcemanager.organizations.getIamPolicy")
	case "setIamPolicy":
		h.setResourceIamPolicy(w, r, resource, "resourcemanager.organizations.setIamPolicy")
	default:
		gcperrors.InvalidArgument(w, "unknown method on organization")
	}
}

func (h *Handler) handleFoldersCollectionGet(w http.ResponseWriter, r *http.Request) {
	col, action := splitColonAction(r.PathValue("foldersCol"))
	if col != "folders" || action != "search" {
		gcperrors.InvalidArgument(w, "expected folders:search")
		return
	}
	if _, ok := h.require(w, r, "resourcemanager.folders.get", "folders/-"); !ok {
		return
	}
	query := r.URL.Query().Get("query")
	list, err := h.Store.SearchFolders(query)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	folders := make([]map[string]any, 0, len(list))
	for _, f := range list {
		folders = append(folders, folderJSON(f))
	}
	writeJSON(w, http.StatusOK, map[string]any{"folders": folders})
}

func (h *Handler) handleListFolders(w http.ResponseWriter, r *http.Request) {
	parent := r.URL.Query().Get("parent")
	if parent == "" {
		gcperrors.InvalidArgument(w, "parent is required")
		return
	}
	if _, ok := h.require(w, r, "resourcemanager.folders.list", parent); !ok {
		return
	}
	showDeleted := strings.EqualFold(r.URL.Query().Get("showDeleted"), "true")
	list, err := h.Store.ListFolders(parent, showDeleted)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	folders := make([]map[string]any, 0, len(list))
	for _, f := range list {
		folders = append(folders, folderJSON(f))
	}
	writeJSON(w, http.StatusOK, map[string]any{"folders": folders})
}

func (h *Handler) handleCreateFolder(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		gcperrors.InvalidArgument(w, "unable to read body")
		return
	}
	var req struct {
		Parent      string `json:"parent"`
		DisplayName string `json:"displayName"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		gcperrors.InvalidArgument(w, "invalid JSON body")
		return
	}
	if req.Parent == "" {
		gcperrors.InvalidArgument(w, "parent is required")
		return
	}
	if req.DisplayName == "" {
		gcperrors.InvalidArgument(w, "displayName is required")
		return
	}
	if _, ok := h.require(w, r, "resourcemanager.folders.create", req.Parent); !ok {
		return
	}
	if strings.HasPrefix(req.Parent, "organizations/") {
		if _, ok, err := h.Store.GetOrganization(req.Parent); err != nil {
			gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
			return
		} else if !ok {
			gcperrors.NotFound(w, "Parent organization not found.")
			return
		}
	} else if strings.HasPrefix(req.Parent, "folders/") {
		if pf, ok, err := h.Store.GetFolder(req.Parent); err != nil {
			gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
			return
		} else if !ok || pf.State != "ACTIVE" {
			gcperrors.NotFound(w, "Parent folder not found.")
			return
		}
	} else {
		gcperrors.InvalidArgument(w, "parent must be organizations/{org} or folders/{folder}")
		return
	}
	f, created, err := h.Store.CreateFolder(store.Folder{
		Parent:      req.Parent,
		DisplayName: req.DisplayName,
	})
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !created {
		gcperrors.WriteREST(w, http.StatusConflict, gcperrors.StatusAlreadyExists, "folder already exists")
		return
	}
	// Lab returns Folder synchronously (GCP returns an LRO Operation).
	writeJSON(w, http.StatusOK, folderJSON(f))
}

func (h *Handler) handleGetFolder(w http.ResponseWriter, r *http.Request) {
	folderID := r.PathValue("folder")
	if folderID == "" || strings.Contains(folderID, ":") {
		gcperrors.InvalidArgument(w, "invalid folder name")
		return
	}
	resource := "folders/" + folderID
	if _, ok := h.require(w, r, "resourcemanager.folders.get", resource); !ok {
		return
	}
	f, ok, err := h.Store.GetFolder(folderID)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Requested entity was not found.")
		return
	}
	writeJSON(w, http.StatusOK, folderJSON(f))
}

func (h *Handler) handlePatchFolder(w http.ResponseWriter, r *http.Request) {
	folderID := r.PathValue("folder")
	if folderID == "" || strings.Contains(folderID, ":") {
		gcperrors.InvalidArgument(w, "invalid folder name")
		return
	}
	resource := "folders/" + folderID
	if _, ok := h.require(w, r, "resourcemanager.folders.update", resource); !ok {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		gcperrors.InvalidArgument(w, "unable to read body")
		return
	}
	var req struct {
		DisplayName string `json:"displayName"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		gcperrors.InvalidArgument(w, "invalid JSON body")
		return
	}
	mask := r.URL.Query().Get("updateMask")
	if mask != "" && !fieldMaskIncludes(mask, "displayName") && !fieldMaskIncludes(mask, "display_name") {
		gcperrors.InvalidArgument(w, "updateMask must include displayName")
		return
	}
	f, ok, err := h.Store.UpdateFolderDisplayName(folderID, req.DisplayName)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Requested entity was not found.")
		return
	}
	writeJSON(w, http.StatusOK, folderJSON(f))
}

func (h *Handler) handleDeleteFolder(w http.ResponseWriter, r *http.Request) {
	folderID := r.PathValue("folder")
	if folderID == "" || strings.Contains(folderID, ":") {
		gcperrors.InvalidArgument(w, "invalid folder name")
		return
	}
	resource := "folders/" + folderID
	if _, ok := h.require(w, r, "resourcemanager.folders.delete", resource); !ok {
		return
	}
	f, ok, err := h.Store.DeleteFolder(folderID)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Requested entity was not found.")
		return
	}
	writeJSON(w, http.StatusOK, folderJSON(f))
}

func (h *Handler) handleFolderPost(w http.ResponseWriter, r *http.Request) {
	raw := r.PathValue("folder")
	folderID, action := splitColonAction(raw)
	if folderID == "" {
		gcperrors.InvalidArgument(w, "invalid folder name")
		return
	}
	resource := "folders/" + folderID
	switch action {
	case "move":
		h.moveFolder(w, r, folderID)
	case "undelete":
		h.undeleteFolder(w, r, folderID)
	case "getIamPolicy":
		h.getResourceIamPolicy(w, r, resource, "resourcemanager.folders.getIamPolicy")
	case "setIamPolicy":
		h.setResourceIamPolicy(w, r, resource, "resourcemanager.folders.setIamPolicy")
	default:
		gcperrors.InvalidArgument(w, "unknown method on folder")
	}
}

func (h *Handler) moveFolder(w http.ResponseWriter, r *http.Request, folderID string) {
	resource := "folders/" + folderID
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		gcperrors.InvalidArgument(w, "unable to read body")
		return
	}
	var req struct {
		DestinationParent string `json:"destinationParent"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		gcperrors.InvalidArgument(w, "invalid JSON body")
		return
	}
	if req.DestinationParent == "" {
		gcperrors.InvalidArgument(w, "destinationParent is required")
		return
	}
	if !strings.HasPrefix(req.DestinationParent, "organizations/") && !strings.HasPrefix(req.DestinationParent, "folders/") {
		gcperrors.InvalidArgument(w, "destinationParent must be organizations/{org} or folders/{folder}")
		return
	}
	// GCP requires move on current parent and destination; lab checks folder + destination.
	if _, ok := h.require(w, r, "resourcemanager.folders.move", resource); !ok {
		return
	}
	if _, ok := h.require(w, r, "resourcemanager.folders.move", req.DestinationParent); !ok {
		return
	}
	if strings.HasPrefix(req.DestinationParent, "organizations/") {
		if _, ok, err := h.Store.GetOrganization(req.DestinationParent); err != nil {
			gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
			return
		} else if !ok {
			gcperrors.NotFound(w, "Destination organization not found.")
			return
		}
	} else {
		if pf, ok, err := h.Store.GetFolder(req.DestinationParent); err != nil {
			gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
			return
		} else if !ok || pf.State != "ACTIVE" {
			gcperrors.NotFound(w, "Destination folder not found.")
			return
		}
	}
	f, ok, err := h.Store.MoveFolder(folderID, req.DestinationParent)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Requested entity was not found.")
		return
	}
	writeJSON(w, http.StatusOK, folderJSON(f))
}

func (h *Handler) undeleteFolder(w http.ResponseWriter, r *http.Request, folderID string) {
	resource := "folders/" + folderID
	if _, ok := h.require(w, r, "resourcemanager.folders.undelete", resource); !ok {
		return
	}
	f, ok, err := h.Store.UndeleteFolder(folderID)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Requested entity was not found.")
		return
	}
	writeJSON(w, http.StatusOK, folderJSON(f))
}

func (h *Handler) getIamPolicy(w http.ResponseWriter, r *http.Request, resource string) {
	h.getResourceIamPolicy(w, r, resource, "resourcemanager.projects.getIamPolicy")
}

func (h *Handler) setIamPolicy(w http.ResponseWriter, r *http.Request, resource string) {
	h.setResourceIamPolicy(w, r, resource, "resourcemanager.projects.setIamPolicy")
}

func (h *Handler) getResourceIamPolicy(w http.ResponseWriter, r *http.Request, resource, permission string) {
	if _, ok := h.require(w, r, permission, resource); !ok {
		return
	}
	if err := restlab.ValidateOptionalJSONObject(r); err != nil {
		gcperrors.InvalidArgument(w, "invalid JSON body")
		return
	}
	raw, ok, err := h.Store.GetIAMPolicyJSON(resource)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		writeJSON(w, http.StatusOK, authz.Policy{Etag: "ACAB"})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (h *Handler) setResourceIamPolicy(w http.ResponseWriter, r *http.Request, resource, permission string) {
	if _, ok := h.require(w, r, permission, resource); !ok {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		gcperrors.InvalidArgument(w, "unable to read body")
		return
	}
	var req struct {
		Policy *authz.Policy `json:"policy"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		gcperrors.InvalidArgument(w, "invalid JSON body")
		return
	}
	if req.Policy == nil {
		gcperrors.InvalidArgument(w, "missing policy field")
		return
	}
	if err := h.Store.PutIAMPolicyJSON(resource, *req.Policy); err != nil {
		if restlab.WritePolicyWriteError(w, err) {
			return
		}
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	restlab.WriteStoredPolicy(w, h.Store, resource)
}

func (h *Handler) testIamPermissions(w http.ResponseWriter, r *http.Request, resource string) {
	// GCP does not require a permission to call testIamPermissions itself.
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
			gcperrors.InvalidArgument(w, "invalid JSON body")
			return
		}
	}
	granted, err := h.Authz.TestIamPermissions(p.Email, p.IsRoot, resource, req.Permissions)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if granted == nil {
		granted = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"permissions": granted})
}

func projectJSONV1(p store.Project) map[string]any {
	var labels any = map[string]string{}
	if p.LabelsJSON != "" {
		_ = json.Unmarshal([]byte(p.LabelsJSON), &labels)
	}
	state := p.State
	if state == "" {
		state = "ACTIVE"
	}
	out := map[string]any{
		"projectNumber":  store.LabProjectNumber(p.ID),
		"projectId":      p.ID,
		"name":           p.DisplayName,
		"lifecycleState": state,
		"labels":         labels,
		"createTime":     p.CreatedAt,
	}
	if typeName, id, ok := splitResourceParent(strings.TrimSpace(p.Parent)); ok {
		out["parent"] = map[string]string{"type": typeName, "id": id}
	}
	return out
}

func splitResourceParent(name string) (typeName, id string, ok bool) {
	i := strings.IndexByte(name, '/')
	if i <= 0 || i == len(name)-1 {
		return "", "", false
	}
	typeName = strings.TrimSuffix(name[:i], "s")
	return typeName, name[i+1:], true
}

func projectJSON(p store.Project) map[string]any {
	var labels any = map[string]string{}
	if p.LabelsJSON != "" {
		_ = json.Unmarshal([]byte(p.LabelsJSON), &labels)
	}
	out := map[string]any{
		"name":        "projects/" + p.ID,
		"projectId":   p.ID,
		"displayName": p.DisplayName,
		"state":       p.State,
		"labels":      labels,
		"createTime":  p.CreatedAt,
	}
	if parent := strings.TrimSpace(p.Parent); parent != "" {
		out["parent"] = parent
	}
	return out
}

func organizationJSON(o store.Organization) map[string]any {
	return map[string]any{
		"name":        o.Name,
		"displayName": o.DisplayName,
		"state":       o.State,
		"createTime":  o.CreatedAt,
		"updateTime":  o.UpdatedAt,
	}
}

func folderJSON(f store.Folder) map[string]any {
	out := map[string]any{
		"name":        f.Name,
		"parent":      f.Parent,
		"displayName": f.DisplayName,
		"state":       f.State,
		"createTime":  f.CreatedAt,
		"updateTime":  f.UpdatedAt,
		"etag":        f.Etag,
	}
	if f.DeleteTime != "" {
		out["deleteTime"] = f.DeleteTime
	}
	return out
}

func splitColonAction(segment string) (id, action string) {
	if i := strings.IndexByte(segment, ':'); i >= 0 {
		return segment[:i], segment[i+1:]
	}
	return segment, ""
}

func fieldMaskIncludes(mask, field string) bool {
	for _, part := range strings.Split(mask, ",") {
		if strings.TrimSpace(part) == field {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
