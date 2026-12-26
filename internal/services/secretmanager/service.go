package secretmanager

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"cloud.google.com/go/iam/apiv1/iampb"
	secretmanagerpb "cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/gcperrors"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/restlab"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// PrincipalFunc extracts the authenticated principal from an HTTP request.
type PrincipalFunc func(r *http.Request) (authn.Principal, bool)

// PrincipalResolver resolves a principal for gRPC.
type PrincipalResolver func(ctx context.Context) (authn.Principal, error)

// Service implements Secret Manager REST + gRPC lab surface.
type Service struct {
	secretmanagerpb.UnimplementedSecretManagerServiceServer

	Store          *store.Store
	Authz          *authz.Evaluator
	HTTPPrincipal  PrincipalFunc
	GRPCPrincipal  PrincipalResolver
	DefaultProject string
}

// RegisterREST mounts Secret Manager v1 REST routes.
func (s *Service) RegisterREST(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/projects/{project}/secrets", s.httpCreateSecret)
	mux.HandleFunc("GET /v1/projects/{project}/secrets", s.httpListSecrets)
	// Secret ids can carry a namespaced slash (for example team/release).
	// Parse the remainder ourselves so gcloud, which does not percent-encode the
	// slash when building the URL path, reaches the same handlers.
	mux.HandleFunc("GET /v1/projects/{project}/secrets/{rest...}", s.httpSecretRestGet)
	mux.HandleFunc("PATCH /v1/projects/{project}/secrets/{rest...}", s.httpSecretRestPatch)
	mux.HandleFunc("DELETE /v1/projects/{project}/secrets/{rest...}", s.httpSecretRestDelete)
	mux.HandleFunc("POST /v1/projects/{project}/secrets/{rest...}", s.httpSecretRestPost)
}

func splitSecretVersionRest(rest string) (secretID, version string, hasVersion, isList bool) {
	if strings.HasSuffix(rest, "/versions") {
		return strings.TrimSuffix(rest, "/versions"), "", false, true
	}
	if idx := strings.LastIndex(rest, "/versions/"); idx >= 0 {
		return rest[:idx], rest[idx+len("/versions/"):], true, false
	}
	return rest, "", false, false
}

func (s *Service) httpSecretRestGet(w http.ResponseWriter, r *http.Request) {
	rest := r.PathValue("rest")
	secretID, version, hasVersion, isList := splitSecretVersionRest(rest)
	switch {
	case isList:
		r.SetPathValue("secret", secretID)
		s.httpListVersions(w, r)
	case hasVersion:
		r.SetPathValue("secret", secretID)
		r.SetPathValue("version", version)
		s.httpVersionGet(w, r)
	default:
		r.SetPathValue("secret", rest)
		s.httpGetSecret(w, r)
	}
}

func (s *Service) httpSecretRestPatch(w http.ResponseWriter, r *http.Request) {
	r.SetPathValue("secret", r.PathValue("rest"))
	s.httpPatchSecret(w, r)
}

func (s *Service) httpSecretRestDelete(w http.ResponseWriter, r *http.Request) {
	r.SetPathValue("secret", r.PathValue("rest"))
	s.httpDeleteSecret(w, r)
}

func (s *Service) httpSecretRestPost(w http.ResponseWriter, r *http.Request) {
	rest := r.PathValue("rest")
	secretID, version, hasVersion, _ := splitSecretVersionRest(rest)
	if hasVersion {
		r.SetPathValue("secret", secretID)
		r.SetPathValue("version", version)
		s.httpVersionPost(w, r)
		return
	}
	r.SetPathValue("secret", rest)
	s.httpSecretPost(w, r)
}

// RegisterGRPC attaches SecretManagerService to gs.
func (s *Service) RegisterGRPC(gs *grpc.Server) {
	secretmanagerpb.RegisterSecretManagerServiceServer(gs, s)
}

func (s *Service) requireHTTP(w http.ResponseWriter, r *http.Request, permission, resource string) bool {
	p, ok := s.HTTPPrincipal(r)
	if !ok {
		gcperrors.Unauthenticated(w, "")
		return false
	}
	allowed, err := s.Authz.Evaluate(p.Email, p.IsRoot, permission, resource)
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

// requireSecretHTTP evaluates permission on the secret resource or the project.
func (s *Service) requireSecretHTTP(w http.ResponseWriter, r *http.Request, permission, secretName, project string) bool {
	p, ok := s.HTTPPrincipal(r)
	if !ok {
		gcperrors.Unauthenticated(w, "")
		return false
	}
	allowed, err := s.Authz.EvaluateAny(p.Email, p.IsRoot, permission, secretName, projectResource(project))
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

func (s *Service) requireGRPC(ctx context.Context, permission, resource string) error {
	if s.GRPCPrincipal == nil {
		return status.Error(codes.Unauthenticated, "gRPC auth resolver not configured")
	}
	p, err := s.GRPCPrincipal(ctx)
	if err != nil {
		return status.Error(codes.Unauthenticated, "unauthenticated")
	}
	allowed, err := s.Authz.Evaluate(p.Email, p.IsRoot, permission, resource)
	if err != nil {
		return status.Errorf(codes.Internal, "%v", err)
	}
	if !allowed {
		return status.Error(codes.PermissionDenied, "permission denied")
	}
	return nil
}

func (s *Service) requireSecretGRPC(ctx context.Context, permission, secretName, project string) error {
	if s.GRPCPrincipal == nil {
		return status.Error(codes.Unauthenticated, "gRPC auth resolver not configured")
	}
	p, err := s.GRPCPrincipal(ctx)
	if err != nil {
		return status.Error(codes.Unauthenticated, "unauthenticated")
	}
	allowed, err := s.Authz.EvaluateAny(p.Email, p.IsRoot, permission, secretName, projectResource(project))
	if err != nil {
		return status.Errorf(codes.Internal, "%v", err)
	}
	if !allowed {
		return status.Error(codes.PermissionDenied, "permission denied")
	}
	return nil
}

func secretResourceName(project, secretID string) string {
	return "projects/" + project + "/secrets/" + secretID
}

func projectResource(project string) string {
	return "projects/" + project
}

func splitColonAction(v string) (id, action string) {
	if i := strings.IndexByte(v, ':'); i >= 0 {
		return v[:i], v[i+1:]
	}
	return v, ""
}

func (s *Service) httpCreateSecret(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	if !s.requireHTTP(w, r, "secretmanager.secrets.create", projectResource(project)) {
		return
	}
	p, ok := s.HTTPPrincipal(r)
	if !ok {
		return
	}
	if !restlab.RequireProjectAPIGates(w, s.Store, p, project, "secretmanager.googleapis.com") {
		return
	}
	secretID := r.URL.Query().Get("secretId")
	if secretID == "" {
		gcperrors.InvalidArgument(w, "secretId query parameter is required")
		return
	}
	var body struct {
		Labels      map[string]string   `json:"labels"`
		Annotations map[string]string   `json:"annotations"`
		Replication map[string]any      `json:"replication"`
		Topics      []map[string]string `json:"topics"`
		Rotation    *struct {
			NextRotationTime string `json:"nextRotationTime"`
			RotationPeriod   string `json:"rotationPeriod"`
		} `json:"rotation"`
		CustomerManagedEncryption *struct {
			KmsKeyName string `json:"kmsKeyName"`
		} `json:"customerManagedEncryption"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	cmek := ""
	if body.CustomerManagedEncryption != nil {
		cmek = body.CustomerManagedEncryption.KmsKeyName
	}
	rotPeriod, nextRot := "", ""
	if body.Rotation != nil {
		rotPeriod = body.Rotation.RotationPeriod
		nextRot = body.Rotation.NextRotationTime
	}
	name := secretResourceName(project, secretID)
	sec, created, err := s.Store.CreateSecretWithRotation(name, project, body.Labels, body.Annotations, body.Replication, cmek, rotPeriod, nextRot, body.Topics)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !created {
		gcperrors.WriteREST(w, http.StatusConflict, gcperrors.StatusAlreadyExists, "secret already exists")
		return
	}
	writeJSON(w, http.StatusOK, secretJSON(sec))
}

func (s *Service) httpListSecrets(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	if !s.requireHTTP(w, r, "secretmanager.secrets.list", projectResource(project)) {
		return
	}
	offset, limit, filter, perr := parseSecretListPage(r)
	if perr != nil {
		gcperrors.InvalidArgument(w, perr.Error())
		return
	}
	list, err := s.Store.ListSecrets(project)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if err := validateSecretFilter(filter); err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	secrets := make([]map[string]any, 0, len(list))
	for i := range list {
		if !secretMatchesFilter(&list[i], filter) {
			continue
		}
		secrets = append(secrets, secretJSON(&list[i]))
	}
	page, next := paginateSecretList(secrets, offset, limit)
	out := map[string]any{"secrets": page, "totalSize": len(secrets)}
	if next != "" {
		out["nextPageToken"] = next
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Service) httpGetSecret(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	secretID, action := splitColonAction(r.PathValue("secret"))
	if action != "" {
		switch action {
		case "getIamPolicy":
			s.httpGetIamPolicy(w, r)
		case "testIamPermissions":
			s.httpTestIamPermissions(w, r)
		default:
			gcperrors.InvalidArgument(w, "unsupported secret method")
		}
		return
	}
	name := secretResourceName(project, secretID)
	if !s.requireSecretHTTP(w, r, "secretmanager.secrets.get", name, project) {
		return
	}
	sec, ok, err := s.Store.GetSecret(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "secret not found")
		return
	}
	writeJSON(w, http.StatusOK, secretJSON(sec))
}

func (s *Service) httpPatchSecret(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	secretID, _ := splitColonAction(r.PathValue("secret"))
	name := secretResourceName(project, secretID)
	if !s.requireSecretHTTP(w, r, "secretmanager.secrets.update", name, project) {
		return
	}
	var body struct {
		Labels      *map[string]string   `json:"labels"`
		Annotations *map[string]string   `json:"annotations"`
		Topics      *[]map[string]string `json:"topics"`
		Rotation    *struct {
			NextRotationTime string `json:"nextRotationTime"`
			RotationPeriod   string `json:"rotationPeriod"`
		} `json:"rotation"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		gcperrors.InvalidArgument(w, "invalid secret patch body")
		return
	}
	var rotPeriod, nextRot *string
	if body.Rotation != nil {
		rotPeriod = &body.Rotation.RotationPeriod
		nextRot = &body.Rotation.NextRotationTime
	}
	sec, err := s.Store.PatchSecretMeta(name, body.Labels, body.Annotations, rotPeriod, nextRot, body.Topics)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			gcperrors.NotFound(w, "secret not found")
			return
		}
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, secretJSON(sec))
}

func (s *Service) httpDeleteSecret(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	secretID, _ := splitColonAction(r.PathValue("secret"))
	name := secretResourceName(project, secretID)
	if !s.requireSecretHTTP(w, r, "secretmanager.secrets.delete", name, project) {
		return
	}
	ok, err := s.Store.DeleteSecret(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "secret not found")
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("{}"))
}

func (s *Service) httpSecretPost(w http.ResponseWriter, r *http.Request) {
	_, action := splitColonAction(r.PathValue("secret"))
	switch action {
	case "addVersion":
		s.httpAddVersion(w, r)
	case "rotateSecret":
		s.httpRotateSecret(w, r)
	case "getIamPolicy":
		s.httpGetIamPolicy(w, r)
	case "setIamPolicy":
		s.httpSetIamPolicy(w, r)
	case "testIamPermissions":
		s.httpTestIamPermissions(w, r)
	default:
		gcperrors.InvalidArgument(w, "unsupported secrets custom method")
	}
}

// httpRotateSecret is lab theatre: creates a new SecretVersion (not an official Secret Manager RPC).
// Official Cloud rotation only publishes Pub/Sub; clients add versions themselves.
func (s *Service) httpRotateSecret(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	secretID, _ := splitColonAction(r.PathValue("secret"))
	name := secretResourceName(project, secretID)
	if !s.requireSecretHTTP(w, r, "secretmanager.versions.add", name, project) {
		return
	}
	var body struct {
		Payload *struct {
			Data string `json:"data"`
		} `json:"payload"`
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &body); err != nil {
			gcperrors.InvalidArgument(w, "invalid rotateSecret body")
			return
		}
	}
	var payload []byte
	if body.Payload != nil && body.Payload.Data != "" {
		data, err := base64.StdEncoding.DecodeString(body.Payload.Data)
		if err != nil {
			gcperrors.InvalidArgument(w, "payload.data must be base64")
			return
		}
		payload = data
	}
	v, _, err := s.Store.RotateSecretTheatre(name, payload)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			gcperrors.NotFound(w, "secret not found")
			return
		}
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, versionJSON(v))
}

func (s *Service) httpGetIamPolicy(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	secretID, _ := splitColonAction(r.PathValue("secret"))
	name := secretResourceName(project, secretID)
	if !s.requireSecretHTTP(w, r, "secretmanager.secrets.getIamPolicy", name, project) {
		return
	}
	if err := restlab.ValidateOptionalJSONObject(r); err != nil {
		gcperrors.InvalidArgument(w, "invalid JSON body")
		return
	}
	if _, ok, err := s.Store.GetSecret(name); err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	} else if !ok {
		gcperrors.NotFound(w, "secret not found")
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

func (s *Service) httpSetIamPolicy(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	secretID, _ := splitColonAction(r.PathValue("secret"))
	name := secretResourceName(project, secretID)
	if !s.requireSecretHTTP(w, r, "secretmanager.secrets.setIamPolicy", name, project) {
		return
	}
	if _, ok, err := s.Store.GetSecret(name); err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	} else if !ok {
		gcperrors.NotFound(w, "secret not found")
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
		gcperrors.InvalidArgument(w, "invalid setIamPolicy body")
		return
	}
	if req.Policy == nil {
		gcperrors.InvalidArgument(w, "missing policy field")
		return
	}
	var caller authn.Principal
	if s.HTTPPrincipal != nil {
		caller, _ = s.HTTPPrincipal(r)
	}
	if reject, err := s.Store.RejectNewIAMMembers(name, caller.IsRoot, *req.Policy); err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	} else if reject {
		gcperrors.PermissionDenied(w, "binding member is not permitted")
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

func (s *Service) httpTestIamPermissions(w http.ResponseWriter, r *http.Request) {
	p, ok := s.HTTPPrincipal(r)
	if !ok {
		gcperrors.Unauthenticated(w, "")
		return
	}
	project := r.PathValue("project")
	secretID, _ := splitColonAction(r.PathValue("secret"))
	name := secretResourceName(project, secretID)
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
	granted, err := s.Authz.TestIamPermissionsAny(p.Email, p.IsRoot, []string{name, projectResource(project)}, req.Permissions)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if granted == nil {
		granted = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"permissions": granted})
}

func (s *Service) httpVersionGet(w http.ResponseWriter, r *http.Request) {
	_, action := splitColonAction(r.PathValue("version"))
	switch action {
	case "access":
		s.httpAccessVersion(w, r)
	case "":
		s.httpGetVersion(w, r)
	default:
		gcperrors.InvalidArgument(w, "unsupported secretVersions custom method")
	}
}

func (s *Service) httpVersionPost(w http.ResponseWriter, r *http.Request) {
	_, action := splitColonAction(r.PathValue("version"))
	switch action {
	case "enable":
		s.httpEnableVersion(w, r)
	case "disable":
		s.httpDisableVersion(w, r)
	case "destroy":
		s.httpDestroyVersion(w, r)
	default:
		gcperrors.InvalidArgument(w, "unsupported secretVersions custom method")
	}
}

func (s *Service) httpAddVersion(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	secretID, _ := splitColonAction(r.PathValue("secret"))
	name := secretResourceName(project, secretID)
	if !s.requireSecretHTTP(w, r, "secretmanager.versions.add", name, project) {
		return
	}
	var body struct {
		Payload struct {
			Data string `json:"data"`
		} `json:"payload"`
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		gcperrors.InvalidArgument(w, "invalid addVersion body")
		return
	}
	data, err := base64.StdEncoding.DecodeString(body.Payload.Data)
	if err != nil {
		gcperrors.InvalidArgument(w, "payload.data must be base64")
		return
	}
	v, err := s.Store.AddSecretVersion(name, data)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			gcperrors.NotFound(w, "secret not found")
			return
		}
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, versionJSON(v))
}

func (s *Service) httpAccessVersion(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	secretID, _ := splitColonAction(r.PathValue("secret"))
	name := secretResourceName(project, secretID)
	version, _ := splitColonAction(r.PathValue("version"))
	if !s.requireSecretHTTP(w, r, "secretmanager.versions.access", name, project) {
		return
	}
	plain, v, err := s.Store.AccessSecretVersion(name, version)
	if err != nil {
		switch {
		case strings.Contains(err.Error(), "not found"):
			gcperrors.NotFound(w, "secret version not found")
		case strings.Contains(err.Error(), "destroyed"):
			gcperrors.WriteREST(w, http.StatusBadRequest, gcperrors.StatusFailedPrecondition, "secret version destroyed")
		case strings.Contains(err.Error(), "disabled"):
			gcperrors.WriteREST(w, http.StatusBadRequest, gcperrors.StatusFailedPrecondition, "secret version disabled")
		default:
			gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"name": v.Name,
		"payload": map[string]any{
			"data":       base64.StdEncoding.EncodeToString(plain),
			"dataCrc32c": strconv.FormatInt(secretDataCrc32c(plain), 10),
		},
	})
}

func (s *Service) httpEnableVersion(w http.ResponseWriter, r *http.Request) {
	s.httpSetVersionState(w, r, store.SecretVersionEnabled, "secretmanager.versions.enable")
}

func (s *Service) httpDisableVersion(w http.ResponseWriter, r *http.Request) {
	s.httpSetVersionState(w, r, store.SecretVersionDisabled, "secretmanager.versions.disable")
}

func (s *Service) httpDestroyVersion(w http.ResponseWriter, r *http.Request) {
	s.httpSetVersionState(w, r, store.SecretVersionDestroyed, "secretmanager.versions.destroy")
}

func (s *Service) httpSetVersionState(w http.ResponseWriter, r *http.Request, state, permission string) {
	project := r.PathValue("project")
	secretID, _ := splitColonAction(r.PathValue("secret"))
	name := secretResourceName(project, secretID)
	version, _ := splitColonAction(r.PathValue("version"))
	if !s.requireSecretHTTP(w, r, permission, name, project) {
		return
	}
	v, err := s.Store.SetSecretVersionState(name, version, state)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			gcperrors.NotFound(w, "secret version not found")
			return
		}
		if strings.Contains(err.Error(), "destroyed") {
			gcperrors.WriteREST(w, http.StatusBadRequest, gcperrors.StatusFailedPrecondition, err.Error())
			return
		}
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, versionJSON(v))
}

func (s *Service) httpListVersions(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	secretID, _ := splitColonAction(r.PathValue("secret"))
	name := secretResourceName(project, secretID)
	if !s.requireSecretHTTP(w, r, "secretmanager.versions.list", name, project) {
		return
	}
	if _, ok, err := s.Store.GetSecret(name); err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	} else if !ok {
		gcperrors.NotFound(w, "secret not found")
		return
	}
	offset, limit, perr := parseSecretVersionListPage(r)
	if perr != nil {
		gcperrors.InvalidArgument(w, perr.Error())
		return
	}
	stateFilter, ferr := parseSecretVersionStateFilter(r.URL.Query().Get("filter"))
	if ferr != nil {
		gcperrors.InvalidArgument(w, ferr.Error())
		return
	}
	list, err := s.Store.ListSecretVersions(name, stateFilter)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	versions := make([]map[string]any, 0, len(list))
	for i := range list {
		versions = append(versions, versionJSON(&list[i]))
	}
	page, next := paginateSecretList(versions, offset, limit)
	out := map[string]any{"versions": page, "totalSize": len(versions)}
	if next != "" {
		out["nextPageToken"] = next
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Service) httpGetVersion(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	secretID, _ := splitColonAction(r.PathValue("secret"))
	name := secretResourceName(project, secretID)
	version, _ := splitColonAction(r.PathValue("version"))
	if !s.requireSecretHTTP(w, r, "secretmanager.versions.get", name, project) {
		return
	}
	v, ok, err := s.Store.GetSecretVersion(name, version)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "secret version not found")
		return
	}
	writeJSON(w, http.StatusOK, versionJSON(v))
}

func secretJSON(sec *store.Secret) map[string]any {
	labels := sec.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	annotations := sec.Annotations
	if annotations == nil {
		annotations = map[string]string{}
	}
	replication := sec.Replication
	if replication == nil || len(replication) == 0 {
		replication = map[string]any{"automatic": map[string]any{}}
	}
	out := map[string]any{
		"name":        sec.Name,
		"createTime":  sec.CreatedAt,
		"etag":        secretEtag(sec.Name, sec.CreatedAt),
		"labels":      labels,
		"annotations": annotations,
		"replication": replication,
	}
	if sec.CMEKKmsKeyName != "" {
		out["customerManagedEncryption"] = map[string]any{"kmsKeyName": sec.CMEKKmsKeyName}
	}
	if sec.RotationPeriod != "" || sec.NextRotationTime != "" {
		rot := map[string]any{}
		if sec.NextRotationTime != "" {
			rot["nextRotationTime"] = sec.NextRotationTime
		}
		if sec.RotationPeriod != "" {
			rot["rotationPeriod"] = sec.RotationPeriod
		}
		out["rotation"] = rot
	}
	if sec.TopicsJSON != "" && sec.TopicsJSON != "[]" {
		var topics []map[string]string
		if err := json.Unmarshal([]byte(sec.TopicsJSON), &topics); err == nil {
			out["topics"] = topics
		}
	}
	return out
}

func parseSecretVersionStateFilter(filter string) (string, error) {
	filter = strings.TrimSpace(filter)
	if filter == "" {
		return "", nil
	}
	// Lab subset: state:ENABLED | state="ENABLED" | state=ENABLED | ENABLED.
	filter = strings.ReplaceAll(filter, `"`, "")
	lower := strings.ToLower(filter)
	value := filter
	switch {
	case strings.HasPrefix(lower, "state:"):
		value = strings.TrimSpace(filter[len("state:"):])
	case strings.HasPrefix(lower, "state="):
		value = strings.TrimSpace(filter[len("state="):])
	}
	value = strings.ToUpper(strings.TrimSpace(value))
	switch value {
	case "ENABLED", "DISABLED", "DESTROYED", "STATE_UNSPECIFIED":
		return value, nil
	default:
		return "", fmt.Errorf("invalid filter %q", filter)
	}
}

func versionJSON(v *store.SecretVersion) map[string]any {
	out := map[string]any{
		"name":       v.Name,
		"createTime": v.CreatedAt,
		"etag":       secretEtag(v.Name, v.State, v.CreatedAt, v.DestroyedAt),
		"state":      v.State,
		"replicationStatus": map[string]any{
			"automatic": map[string]any{},
		},
	}
	if v.DestroyedAt != "" {
		out["destroyTime"] = v.DestroyedAt
	}
	return out
}

func secretEtag(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return base64.RawURLEncoding.EncodeToString(sum[:8])
}

func secretDataCrc32c(data []byte) int64 {
	return int64(crc32.Checksum(data, crc32.MakeTable(crc32.Castagnoli)))
}

func parseSecretPageQuery(r *http.Request) (offset, limit int, err error) {
	limit = 100
	q := r.URL.Query()
	if raw := strings.TrimSpace(q.Get("pageSize")); raw != "" {
		n, perr := strconv.Atoi(raw)
		if perr != nil || n < 0 || n > 1000 {
			return 0, 0, errors.New("Invalid value for pageSize")
		}
		if n > 0 {
			limit = n
		}
	}
	if raw := strings.TrimSpace(q.Get("pageToken")); raw != "" {
		decoded, derr := base64.RawURLEncoding.DecodeString(raw)
		if derr != nil {
			return 0, 0, errors.New("Invalid value for pageToken")
		}
		n, aerr := strconv.Atoi(string(decoded))
		if aerr != nil || n < 0 {
			return 0, 0, errors.New("Invalid value for pageToken")
		}
		offset = n
	}
	return offset, limit, nil
}

func parseSecretListPage(r *http.Request) (offset, limit int, filter string, err error) {
	offset, limit, err = parseSecretPageQuery(r)
	filter = strings.TrimSpace(r.URL.Query().Get("filter"))
	return offset, limit, filter, err
}

func parseSecretVersionListPage(r *http.Request) (offset, limit int, err error) {
	return parseSecretPageQuery(r)
}

func validateSecretFilter(filter string) error {
	filter = strings.TrimSpace(filter)
	if filter == "" {
		return nil
	}
	for _, clause := range strings.Fields(filter) {
		if strings.EqualFold(clause, "and") {
			continue
		}
		clause = strings.Trim(clause, `"`)
		switch {
		case strings.HasPrefix(clause, "labels."):
			kv := strings.TrimPrefix(clause, "labels.")
			key, want, ok := strings.Cut(kv, "=")
			if !ok || key == "" || want == "" {
				return fmt.Errorf("invalid filter %q", clause)
			}
		case strings.HasPrefix(clause, "labels:"):
			kv := strings.TrimPrefix(clause, "labels:")
			key, want, ok := strings.Cut(kv, "=")
			if !ok || key == "" || want == "" {
				return fmt.Errorf("invalid filter %q", clause)
			}
		case strings.HasPrefix(clause, "name:"):
			if strings.TrimPrefix(clause, "name:") == "" {
				return fmt.Errorf("invalid filter %q", clause)
			}
		case strings.HasPrefix(clause, "name="):
			if strings.TrimPrefix(clause, "name=") == "" {
				return fmt.Errorf("invalid filter %q", clause)
			}
		default:
			return fmt.Errorf("invalid filter %q", clause)
		}
	}
	return nil
}

func secretMatchesFilter(sec *store.Secret, filter string) bool {
	filter = strings.TrimSpace(filter)
	if filter == "" {
		return true
	}
	for _, clause := range strings.Fields(filter) {
		if strings.EqualFold(clause, "and") {
			continue
		}
		clause = strings.Trim(clause, `"`)
		switch {
		case strings.HasPrefix(clause, "labels."):
			kv := strings.TrimPrefix(clause, "labels.")
			key, want, ok := strings.Cut(kv, "=")
			if !ok || sec.Labels[key] != want {
				return false
			}
		case strings.HasPrefix(clause, "labels:"):
			kv := strings.TrimPrefix(clause, "labels:")
			key, want, ok := strings.Cut(kv, "=")
			if !ok || sec.Labels[key] != want {
				return false
			}
		case strings.HasPrefix(clause, "name:"):
			if !strings.Contains(sec.Name, strings.TrimPrefix(clause, "name:")) {
				return false
			}
		case strings.HasPrefix(clause, "name="):
			if !strings.HasSuffix(sec.Name, strings.TrimPrefix(clause, "name=")) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func paginateSecretList(items []map[string]any, offset, limit int) ([]map[string]any, string) {
	if offset >= len(items) {
		return []map[string]any{}, ""
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	next := ""
	if end < len(items) {
		next = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(end)))
	}
	return items[offset:end], next
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// --- gRPC ---

func (s *Service) CreateSecret(ctx context.Context, req *secretmanagerpb.CreateSecretRequest) (*secretmanagerpb.Secret, error) {
	project := strings.TrimPrefix(req.GetParent(), "projects/")
	if project == "" || strings.Contains(project, "/") {
		return nil, status.Error(codes.InvalidArgument, "invalid parent")
	}
	if err := s.requireGRPC(ctx, "secretmanager.secrets.create", projectResource(project)); err != nil {
		return nil, err
	}
	name := secretResourceName(project, req.GetSecretId())
	var replication map[string]any
	cmek := ""
	var labels, annotations map[string]string
	if req.GetSecret() != nil {
		labels = req.GetSecret().GetLabels()
		annotations = req.GetSecret().GetAnnotations()
		if req.GetSecret().GetReplication() != nil {
			raw, _ := json.Marshal(req.GetSecret().GetReplication())
			_ = json.Unmarshal(raw, &replication)
		}
		if req.GetSecret().GetCustomerManagedEncryption() != nil {
			cmek = req.GetSecret().GetCustomerManagedEncryption().GetKmsKeyName()
		}
	}
	sec, created, err := s.Store.CreateSecretWithMeta(name, project, labels, annotations, replication, cmek)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	if !created {
		return nil, status.Error(codes.AlreadyExists, "secret already exists")
	}
	return secretPB(sec), nil
}

func (s *Service) GetSecret(ctx context.Context, req *secretmanagerpb.GetSecretRequest) (*secretmanagerpb.Secret, error) {
	project := projectFromSecretName(req.GetName())
	if err := s.requireSecretGRPC(ctx, "secretmanager.secrets.get", req.GetName(), project); err != nil {
		return nil, err
	}
	sec, ok, err := s.Store.GetSecret(req.GetName())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	if !ok {
		return nil, status.Error(codes.NotFound, "secret not found")
	}
	return secretPB(sec), nil
}

func (s *Service) UpdateSecret(ctx context.Context, req *secretmanagerpb.UpdateSecretRequest) (*secretmanagerpb.Secret, error) {
	name := req.GetSecret().GetName()
	project := projectFromSecretName(name)
	if err := s.requireSecretGRPC(ctx, "secretmanager.secrets.update", name, project); err != nil {
		return nil, err
	}
	paths := req.GetUpdateMask().GetPaths()
	if len(paths) == 0 {
		return nil, status.Error(codes.InvalidArgument, "update_mask required")
	}
	var labels, annotations *map[string]string
	for _, p := range paths {
		switch p {
		case "labels":
			l := req.GetSecret().GetLabels()
			if l == nil {
				l = map[string]string{}
			}
			labels = &l
		case "annotations":
			a := req.GetSecret().GetAnnotations()
			if a == nil {
				a = map[string]string{}
			}
			annotations = &a
		}
	}
	sec, err := s.Store.PatchSecret(name, labels, annotations)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			return nil, status.Error(codes.NotFound, "secret not found")
		}
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	return secretPB(sec), nil
}

func (s *Service) ListSecrets(ctx context.Context, req *secretmanagerpb.ListSecretsRequest) (*secretmanagerpb.ListSecretsResponse, error) {
	project := strings.TrimPrefix(req.GetParent(), "projects/")
	if project == "" || strings.Contains(project, "/") {
		return nil, status.Error(codes.InvalidArgument, "invalid parent")
	}
	if err := s.requireGRPC(ctx, "secretmanager.secrets.list", projectResource(project)); err != nil {
		return nil, err
	}
	list, err := s.Store.ListSecrets(project)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	out := &secretmanagerpb.ListSecretsResponse{TotalSize: int32(len(list))}
	for i := range list {
		out.Secrets = append(out.Secrets, secretPB(&list[i]))
	}
	return out, nil
}

func (s *Service) DeleteSecret(ctx context.Context, req *secretmanagerpb.DeleteSecretRequest) (*emptypb.Empty, error) {
	project := projectFromSecretName(req.GetName())
	if err := s.requireSecretGRPC(ctx, "secretmanager.secrets.delete", req.GetName(), project); err != nil {
		return nil, err
	}
	ok, err := s.Store.DeleteSecret(req.GetName())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	if !ok {
		return nil, status.Error(codes.NotFound, "secret not found")
	}
	return &emptypb.Empty{}, nil
}

func (s *Service) AddSecretVersion(ctx context.Context, req *secretmanagerpb.AddSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
	project := projectFromSecretName(req.GetParent())
	if err := s.requireSecretGRPC(ctx, "secretmanager.versions.add", req.GetParent(), project); err != nil {
		return nil, err
	}
	payload := req.GetPayload().GetData()
	v, err := s.Store.AddSecretVersion(req.GetParent(), payload)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			return nil, status.Error(codes.NotFound, "secret not found")
		}
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	return versionPB(v), nil
}

func (s *Service) AccessSecretVersion(ctx context.Context, req *secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
	secretName, versionID, ok := store.ParseSecretVersionName(req.GetName())
	if !ok {
		return nil, status.Error(codes.InvalidArgument, "invalid version name")
	}
	project := projectFromSecretName(secretName)
	if err := s.requireSecretGRPC(ctx, "secretmanager.versions.access", secretName, project); err != nil {
		return nil, err
	}
	plain, v, err := s.Store.AccessSecretVersion(secretName, versionID)
	if err != nil {
		switch {
		case strings.Contains(err.Error(), "not found"):
			return nil, status.Error(codes.NotFound, "secret version not found")
		case strings.Contains(err.Error(), "destroyed"), strings.Contains(err.Error(), "disabled"):
			return nil, status.Error(codes.FailedPrecondition, err.Error())
		default:
			return nil, status.Errorf(codes.Internal, "%v", err)
		}
	}
	crc := secretDataCrc32c(plain)
	return &secretmanagerpb.AccessSecretVersionResponse{
		Name:    v.Name,
		Payload: &secretmanagerpb.SecretPayload{Data: plain, DataCrc32C: &crc},
	}, nil
}

func (s *Service) EnableSecretVersion(ctx context.Context, req *secretmanagerpb.EnableSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
	return s.grpcSetState(ctx, req.GetName(), store.SecretVersionEnabled, "secretmanager.versions.enable")
}

func (s *Service) DisableSecretVersion(ctx context.Context, req *secretmanagerpb.DisableSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
	return s.grpcSetState(ctx, req.GetName(), store.SecretVersionDisabled, "secretmanager.versions.disable")
}

func (s *Service) DestroySecretVersion(ctx context.Context, req *secretmanagerpb.DestroySecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
	return s.grpcSetState(ctx, req.GetName(), store.SecretVersionDestroyed, "secretmanager.versions.destroy")
}

func (s *Service) grpcSetState(ctx context.Context, name, state, permission string) (*secretmanagerpb.SecretVersion, error) {
	secretName, versionID, ok := store.ParseSecretVersionName(name)
	if !ok {
		return nil, status.Error(codes.InvalidArgument, "invalid version name")
	}
	project := projectFromSecretName(secretName)
	if err := s.requireSecretGRPC(ctx, permission, secretName, project); err != nil {
		return nil, err
	}
	v, err := s.Store.SetSecretVersionState(secretName, versionID, state)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			return nil, status.Error(codes.NotFound, "secret version not found")
		}
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	return versionPB(v), nil
}

func (s *Service) GetIamPolicy(ctx context.Context, req *iampb.GetIamPolicyRequest) (*iampb.Policy, error) {
	project := projectFromSecretName(req.GetResource())
	if err := s.requireSecretGRPC(ctx, "secretmanager.secrets.getIamPolicy", req.GetResource(), project); err != nil {
		return nil, err
	}
	raw, ok, err := s.Store.GetIAMPolicyJSON(req.GetResource())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	if !ok {
		return &iampb.Policy{Etag: []byte("ACAB")}, nil
	}
	return authzToIAMPolicy(raw)
}

func (s *Service) SetIamPolicy(ctx context.Context, req *iampb.SetIamPolicyRequest) (*iampb.Policy, error) {
	project := projectFromSecretName(req.GetResource())
	if err := s.requireSecretGRPC(ctx, "secretmanager.secrets.setIamPolicy", req.GetResource(), project); err != nil {
		return nil, err
	}
	pol := iamPolicyToAuthz(req.GetPolicy())
	caller, err := s.GRPCPrincipal(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, "unauthenticated")
	}
	if reject, err := s.Store.RejectNewIAMMembers(req.GetResource(), caller.IsRoot, pol); err != nil {
		return nil, status.Errorf(codes.Internal, "%v", err)
	} else if reject {
		return nil, status.Error(codes.PermissionDenied, "binding member is not permitted")
	}
	if err := s.Store.PutIAMPolicyJSON(req.GetResource(), pol); err != nil {
		if errors.Is(err, store.ErrIAMPolicyEtagMismatch) {
			return nil, status.Error(codes.Aborted, "There were concurrent policy changes. Please retry the whole read-modify-write with exponential backoff.")
		}
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	raw, ok, err := s.Store.GetIAMPolicyJSON(req.GetResource())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	if !ok {
		return req.GetPolicy(), nil
	}
	return authzToIAMPolicy(raw)
}

func (s *Service) TestIamPermissions(ctx context.Context, req *iampb.TestIamPermissionsRequest) (*iampb.TestIamPermissionsResponse, error) {
	if s.GRPCPrincipal == nil {
		return nil, status.Error(codes.Unauthenticated, "gRPC auth resolver not configured")
	}
	p, err := s.GRPCPrincipal(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, "unauthenticated")
	}
	project := projectFromSecretName(req.GetResource())
	granted, err := s.Authz.TestIamPermissionsAny(p.Email, p.IsRoot, []string{req.GetResource(), projectResource(project)}, req.GetPermissions())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	return &iampb.TestIamPermissionsResponse{Permissions: granted}, nil
}

func authzToIAMPolicy(raw []byte) (*iampb.Policy, error) {
	var pol authz.Policy
	if err := json.Unmarshal(raw, &pol); err != nil {
		return nil, status.Errorf(codes.Internal, "parse policy: %v", err)
	}
	out := &iampb.Policy{Etag: []byte(pol.Etag)}
	for _, b := range pol.Bindings {
		out.Bindings = append(out.Bindings, &iampb.Binding{Role: b.Role, Members: b.Members})
	}
	return out, nil
}

func iamPolicyToAuthz(p *iampb.Policy) authz.Policy {
	out := authz.Policy{Etag: string(p.GetEtag())}
	for _, b := range p.GetBindings() {
		out.Bindings = append(out.Bindings, authz.Binding{Role: b.GetRole(), Members: b.GetMembers()})
	}
	return out
}

func projectFromSecretName(name string) string {
	parts := strings.Split(name, "/")
	if len(parts) >= 2 && parts[0] == "projects" {
		return parts[1]
	}
	return ""
}

func secretPB(sec *store.Secret) *secretmanagerpb.Secret {
	out := &secretmanagerpb.Secret{
		Name:        sec.Name,
		Labels:      sec.Labels,
		Annotations: sec.Annotations,
	}
	if t, err := parseTime(sec.CreatedAt); err == nil {
		out.CreateTime = timestamppb.New(t)
	}
	if sec.CMEKKmsKeyName != "" {
		out.CustomerManagedEncryption = &secretmanagerpb.CustomerManagedEncryption{KmsKeyName: sec.CMEKKmsKeyName}
	}
	if len(sec.Replication) > 0 {
		if _, ok := sec.Replication["automatic"]; ok {
			out.Replication = &secretmanagerpb.Replication{
				Replication: &secretmanagerpb.Replication_Automatic_{
					Automatic: &secretmanagerpb.Replication_Automatic{},
				},
			}
		} else if um, ok := sec.Replication["userManaged"].(map[string]any); ok {
			userManaged := &secretmanagerpb.Replication_UserManaged{}
			if reps, ok := um["replicas"].([]any); ok {
				for _, r := range reps {
					rm, _ := r.(map[string]any)
					loc, _ := rm["location"].(string)
					if loc != "" {
						userManaged.Replicas = append(userManaged.Replicas, &secretmanagerpb.Replication_UserManaged_Replica{Location: loc})
					}
				}
			}
			out.Replication = &secretmanagerpb.Replication{
				Replication: &secretmanagerpb.Replication_UserManaged_{UserManaged: userManaged},
			}
		}
	}
	if out.Replication == nil {
		out.Replication = &secretmanagerpb.Replication{
			Replication: &secretmanagerpb.Replication_Automatic_{
				Automatic: &secretmanagerpb.Replication_Automatic{},
			},
		}
	}
	return out
}

func (s *Service) ListSecretVersions(ctx context.Context, req *secretmanagerpb.ListSecretVersionsRequest) (*secretmanagerpb.ListSecretVersionsResponse, error) {
	project := projectFromSecretName(req.GetParent())
	if err := s.requireSecretGRPC(ctx, "secretmanager.versions.list", req.GetParent(), project); err != nil {
		return nil, err
	}
	stateFilter, ferr := parseSecretVersionStateFilter(req.GetFilter())
	if ferr != nil {
		return nil, status.Error(codes.InvalidArgument, ferr.Error())
	}
	list, err := s.Store.ListSecretVersions(req.GetParent(), stateFilter)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	out := &secretmanagerpb.ListSecretVersionsResponse{TotalSize: int32(len(list))}
	for i := range list {
		out.Versions = append(out.Versions, versionPB(&list[i]))
	}
	return out, nil
}

func versionPB(v *store.SecretVersion) *secretmanagerpb.SecretVersion {
	out := &secretmanagerpb.SecretVersion{Name: v.Name}
	switch v.State {
	case store.SecretVersionEnabled:
		out.State = secretmanagerpb.SecretVersion_ENABLED
	case store.SecretVersionDisabled:
		out.State = secretmanagerpb.SecretVersion_DISABLED
	case store.SecretVersionDestroyed:
		out.State = secretmanagerpb.SecretVersion_DESTROYED
	}
	if t, err := parseTime(v.CreatedAt); err == nil {
		out.CreateTime = timestamppb.New(t)
	}
	return out
}

func parseTime(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, s)
}
