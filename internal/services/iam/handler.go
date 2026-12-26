package iam

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/gcperrors"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/jwtutil"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/restlab"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

// PrincipalFunc extracts the authenticated principal from a request context.
type PrincipalFunc func(r *http.Request) (authn.Principal, bool)

// Handler serves IAM Admin REST for service accounts and keys.
type Handler struct {
	Store     *store.Store
	Authz     *authz.Evaluator
	Principal PrincipalFunc
	Now       func() time.Time
	// STSFetch optionally overrides discovery/JWKS GET after httpegress.Validate (unit tests).
	STSFetch func(url string) ([]byte, error)
}

// Mount registers IAM Admin routes on mux.
func (h *Handler) Mount(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/projects/{project}/serviceAccounts", h.listServiceAccounts)
	mux.HandleFunc("POST /v1/projects/{project}/serviceAccounts", h.createServiceAccount)
	mux.HandleFunc("GET /v1/projects/{project}/serviceAccounts/{account}", h.getServiceAccount)
	mux.HandleFunc("PATCH /v1/projects/{project}/serviceAccounts/{account}", h.patchServiceAccount)
	mux.HandleFunc("DELETE /v1/projects/{project}/serviceAccounts/{account}", h.deleteServiceAccount)
	mux.HandleFunc("POST /v1/projects/{project}/serviceAccounts/{account}", h.serviceAccountPost)
	mux.HandleFunc("GET /v1/projects/{project}/serviceAccounts/{account}/keys", h.listKeys)
	mux.HandleFunc("POST /v1/projects/{project}/serviceAccounts/{account}/keys", h.createKey)
	mux.HandleFunc("GET /v1/projects/{project}/serviceAccounts/{account}/keys/{key}", h.getKey)
	mux.HandleFunc("DELETE /v1/projects/{project}/serviceAccounts/{account}/keys/{key}", h.deleteKey)
	h.MountRoles(mux)
	h.mountPredefinedRoles(mux)
	h.MountWIF(mux)
	h.MountSTS(mux)
	h.MountOAuth(mux)
	mux.HandleFunc("POST /iamcredentials.googleapis.com/v1/projects/{project}/serviceAccounts/{account}", h.serviceAccountPost)
}

func (h *Handler) principal(r *http.Request) (authn.Principal, bool) {
	if h.Principal != nil {
		return h.Principal(r)
	}
	return authn.Principal{}, false
}

func (h *Handler) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now().UTC()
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

func (h *Handler) createServiceAccount(w http.ResponseWriter, r *http.Request) {
	projectID := r.PathValue("project")
	resource := "projects/" + projectID
	if _, ok := h.require(w, r, "iam.serviceAccounts.create", resource); !ok {
		return
	}
	// Optional Service Usage gate: refuse creates when iam.googleapis.com is DISABLED.
	enabled, err := h.Store.IsServiceEnabled(projectID, "iam.googleapis.com")
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !enabled {
		gcperrors.WriteREST(w, http.StatusBadRequest, gcperrors.StatusFailedPrecondition,
			"Service iam.googleapis.com is disabled for this project.")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		gcperrors.InvalidArgument(w, "unable to read body")
		return
	}
	var req struct {
		AccountID      string `json:"accountId"`
		ServiceAccount struct {
			DisplayName string `json:"displayName"`
			Description string `json:"description"`
		} `json:"serviceAccount"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		gcperrors.InvalidArgument(w, "invalid JSON body")
		return
	}
	accountID := strings.TrimSpace(req.AccountID)
	if !validAccountID(accountID) {
		gcperrors.InvalidArgument(w, "accountId must be 6-30 characters matching [a-z]([-a-z0-9]*[a-z0-9])")
		return
	}
	email := accountID + "@" + projectID + ".iam.gserviceaccount.com"
	uniqueID := newUniqueID()
	created := h.now().Format(time.RFC3339Nano)
	err = h.Store.CreateServiceAccount(store.ServiceAccount{
		ProjectID:   projectID,
		Email:       email,
		UniqueID:    uniqueID,
		DisplayName: req.ServiceAccount.DisplayName,
		CreatedAt:   created,
	})
	if errors.Is(err, store.ErrAlreadyExists) {
		gcperrors.WriteREST(w, http.StatusConflict, gcperrors.StatusAlreadyExists, "service account already exists")
		return
	}
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, saJSON(store.ServiceAccount{
		ProjectID:   projectID,
		Email:       email,
		UniqueID:    uniqueID,
		DisplayName: req.ServiceAccount.DisplayName,
		CreatedAt:   created,
	}))
}

func (h *Handler) listServiceAccounts(w http.ResponseWriter, r *http.Request) {
	projectID := r.PathValue("project")
	resource := "projects/" + projectID
	if _, ok := h.require(w, r, "iam.serviceAccounts.list", resource); !ok {
		return
	}
	list, err := h.Store.ListServiceAccounts(projectID)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	offset, limit, perr := restlab.ParsePageParams(r, 50, 1000)
	if perr != nil {
		gcperrors.InvalidArgument(w, perr.Error())
		return
	}
	accounts := make([]map[string]any, 0, len(list))
	for _, sa := range list {
		accounts = append(accounts, saJSON(sa))
	}
	page, next := restlab.PageSlice(accounts, offset, limit)
	out := map[string]any{"accounts": page}
	if next != "" {
		out["nextPageToken"] = next
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) getServiceAccount(w http.ResponseWriter, r *http.Request) {
	projectID := r.PathValue("project")
	account := decodeAccount(r.PathValue("account"))
	if strings.Contains(account, ":") {
		gcperrors.InvalidArgument(w, "use POST for service account custom methods")
		return
	}
	resource := "projects/" + projectID
	if _, ok := h.require(w, r, "iam.serviceAccounts.get", resource); !ok {
		return
	}
	sa, ok, err := h.Store.GetServiceAccountInProject(projectID, account)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Service account does not exist.")
		return
	}
	writeJSON(w, http.StatusOK, saJSON(sa))
}

func (h *Handler) patchServiceAccount(w http.ResponseWriter, r *http.Request) {
	projectID := r.PathValue("project")
	account := decodeAccount(r.PathValue("account"))
	if strings.Contains(account, ":") {
		gcperrors.InvalidArgument(w, "invalid service account name")
		return
	}
	resource := "projects/" + projectID
	if _, ok := h.require(w, r, "iam.serviceAccounts.update", resource); !ok {
		return
	}
	sa, ok, err := h.Store.GetServiceAccountInProject(projectID, account)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Service account does not exist.")
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		gcperrors.InvalidArgument(w, "unable to read body")
		return
	}
	var req struct {
		ServiceAccount struct {
			DisplayName string `json:"displayName"`
		} `json:"serviceAccount"`
		DisplayName string `json:"displayName"`
		UpdateMask  string `json:"updateMask"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		gcperrors.InvalidArgument(w, "invalid JSON body")
		return
	}
	mask := req.UpdateMask
	if mask == "" {
		mask = r.URL.Query().Get("updateMask")
	}
	displayName := req.ServiceAccount.DisplayName
	if displayName == "" {
		displayName = req.DisplayName
	}
	if mask != "" && !fieldMaskIncludes(mask, "displayName") && !fieldMaskIncludes(mask, "serviceAccount.displayName") {
		gcperrors.InvalidArgument(w, "updateMask must include displayName")
		return
	}
	updated, ok, err := h.Store.UpdateServiceAccountDisplayName(sa.Email, displayName)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Service account does not exist.")
		return
	}
	writeJSON(w, http.StatusOK, saJSON(updated))
}

func (h *Handler) serviceAccountPost(w http.ResponseWriter, r *http.Request) {
	projectID := r.PathValue("project")
	raw := decodeAccount(r.PathValue("account"))
	account, action := splitColonAction(raw)
	if account == "" || action == "" {
		gcperrors.InvalidArgument(w, "expected serviceAccounts/{account}:enable|disable|undelete|signBlob|signJwt|generateAccessToken|generateIdToken|getIamPolicy|setIamPolicy|testIamPermissions")
		return
	}
	projectResource := "projects/" + projectID

	if action == "undelete" {
		h.undeleteServiceAccount(w, r, projectID, projectResource, account)
		return
	}

	sa, ok, err := h.resolveServiceAccount(projectID, account)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Service account does not exist.")
		return
	}
	if projectID == "-" {
		projectResource = "projects/" + sa.ProjectID
	}
	saResource := fmt.Sprintf("projects/%s/serviceAccounts/%s", sa.ProjectID, sa.Email)

	switch action {
	case "enable":
		if _, ok := h.require(w, r, "iam.serviceAccounts.enable", projectResource); !ok {
			return
		}
		_, ok, err := h.Store.SetServiceAccountDisabled(sa.Email, false)
		if err != nil {
			gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
			return
		}
		if !ok {
			gcperrors.NotFound(w, "Service account does not exist.")
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{}"))
	case "disable":
		if _, ok := h.require(w, r, "iam.serviceAccounts.disable", projectResource); !ok {
			return
		}
		_, ok, err := h.Store.SetServiceAccountDisabled(sa.Email, true)
		if err != nil {
			gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
			return
		}
		if !ok {
			gcperrors.NotFound(w, "Service account does not exist.")
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{}"))
	case "signBlob":
		h.signBlob(w, r, projectResource, sa)
	case "signJwt":
		h.signJwt(w, r, projectResource, sa)
	case "generateAccessToken":
		h.generateAccessToken(w, r, projectResource, sa)
	case "generateIdToken":
		h.generateIdToken(w, r, projectResource, sa)
	case "getIamPolicy":
		h.getIamPolicy(w, r, projectResource, saResource)
	case "setIamPolicy":
		h.setIamPolicy(w, r, projectResource, saResource)
	case "testIamPermissions":
		h.testIamPermissions(w, r, saResource)
	default:
		gcperrors.InvalidArgument(w, "unknown method on service account")
	}
}

func (h *Handler) resolveServiceAccount(projectID, account string) (store.ServiceAccount, bool, error) {
	if projectID == "-" {
		return h.Store.GetServiceAccount(account)
	}
	return h.Store.GetServiceAccountInProject(projectID, account)
}

func (h *Handler) checkVPCSCCredentials(w http.ResponseWriter, p authn.Principal, sa store.ServiceAccount) bool {
	return restlab.RequireVPCSCPrincipal(w, h.Store, p, sa.ProjectID, "iamcredentials.googleapis.com")
}

// generateAccessToken mints a lab Bearer token for the target SA (impersonation theatre).
// Shape matches IAM Credentials generateAccessToken (accessToken + expireTime).
// Authz requires iam.serviceAccounts.getAccessToken on the SA resource (TokenCreator)
// or the parent project (owner / explicit grant). Root still bypasses.
func (h *Handler) generateAccessToken(w http.ResponseWriter, r *http.Request, projectResource string, sa store.ServiceAccount) {
	saResource := fmt.Sprintf("projects/%s/serviceAccounts/%s", sa.ProjectID, sa.Email)
	p, ok := h.principal(r)
	if !ok {
		gcperrors.Unauthenticated(w, "")
		return
	}
	allowed, err := h.Authz.EvaluateAny(p.Email, p.IsRoot, "iam.serviceAccounts.getAccessToken", saResource, projectResource)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !allowed {
		gcperrors.PermissionDenied(w, "")
		return
	}
	if !h.checkVPCSCCredentials(w, p, sa) {
		return
	}
	if sa.Disabled {
		gcperrors.WriteREST(w, http.StatusBadRequest, gcperrors.StatusFailedPrecondition, "service account is disabled")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		gcperrors.InvalidArgument(w, "unable to read body")
		return
	}
	var req struct {
		Delegates []string        `json:"delegates"`
		Scope     stringListValue `json:"scope"`
		Lifetime  string          `json:"lifetime"`
	}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			gcperrors.InvalidArgument(w, "invalid JSON body")
			return
		}
	}
	scopes := authn.NormalizeScopes(req.Scope)
	if len(scopes) == 0 {
		gcperrors.InvalidArgument(w, "scope is required")
		return
	}
	if err := authn.ValidateOAuthScopes(scopes); err != nil {
		gcperrors.InvalidArgument(w, "invalid scope")
		return
	}
	_ = req.Delegates // accepted, not enforced (lab theatre)
	lifetime := time.Hour
	if req.Lifetime != "" {
		secs, ok := parseDurationSeconds(req.Lifetime)
		if !ok || secs <= 0 || secs > 12*3600 {
			gcperrors.InvalidArgument(w, "lifetime must be a Duration ending in s, between 1s and 43200s")
			return
		}
		lifetime = time.Duration(secs) * time.Second
	}
	token := newAccessToken()
	expire := h.now().Add(lifetime)
	if err := h.Store.PutAccessTokenWithScopes(authn.HashToken(token), sa.Email, expire, scopes); err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"accessToken": token,
		"expireTime":  expire.UTC().Format(time.RFC3339Nano),
	})
}

// generateIdToken mints a Google-shaped RS256 OIDC ID token for the target SA.
// Authz requires iam.serviceAccounts.getOpenIdToken on the SA resource or parent project.
func (h *Handler) generateIdToken(w http.ResponseWriter, r *http.Request, projectResource string, sa store.ServiceAccount) {
	saResource := fmt.Sprintf("projects/%s/serviceAccounts/%s", sa.ProjectID, sa.Email)
	p, ok := h.principal(r)
	if !ok {
		gcperrors.Unauthenticated(w, "")
		return
	}
	allowed, err := h.Authz.EvaluateAny(p.Email, p.IsRoot, "iam.serviceAccounts.getOpenIdToken", saResource, projectResource)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !allowed {
		gcperrors.PermissionDenied(w, "")
		return
	}
	if !h.checkVPCSCCredentials(w, p, sa) {
		return
	}
	if sa.Disabled {
		gcperrors.WriteREST(w, http.StatusBadRequest, gcperrors.StatusFailedPrecondition, "service account is disabled")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		gcperrors.InvalidArgument(w, "unable to read body")
		return
	}
	var req struct {
		Delegates                  []string `json:"delegates"`
		Audience                   string   `json:"audience"`
		IncludeEmail               bool     `json:"includeEmail"`
		OrganizationNumberIncluded bool     `json:"organizationNumberIncluded"`
	}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			gcperrors.InvalidArgument(w, "invalid JSON body")
			return
		}
	}
	_ = req.Delegates // accepted, not enforced (lab theatre)
	audience := strings.TrimSpace(req.Audience)
	if audience == "" {
		gcperrors.InvalidArgument(w, "audience is required")
		return
	}
	var orgNumber any
	if req.OrganizationNumberIncluded {
		orgNumber, err = h.serviceAccountOrganizationNumber(sa)
		if err != nil {
			gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
			return
		}
	}
	token, err := jwtutil.SignServiceAccountIDToken(jwtutil.ServiceAccountIDTokenOptions{
		Subject:                   sa.UniqueID,
		Email:                     sa.Email,
		Audience:                  audience,
		IncludeEmail:              req.IncludeEmail,
		IncludeOrganizationNumber: req.OrganizationNumberIncluded,
		OrganizationNumber:        orgNumber,
		Now:                       h.now().UTC(),
	})
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": token})
}

// serviceAccountOrganizationNumber returns the numeric organization number of
// the organization above the service account's project, or nil when the
// project has no organization parent.
func (h *Handler) serviceAccountOrganizationNumber(sa store.ServiceAccount) (any, error) {
	project, ok, err := h.Store.GetProject(sa.ProjectID)
	if err != nil || !ok {
		return nil, err
	}
	cur := strings.TrimSpace(project.Parent)
	seen := map[string]bool{}
	for depth := 0; depth < 32 && cur != ""; depth++ {
		if seen[cur] {
			break
		}
		seen[cur] = true
		if strings.HasPrefix(cur, "organizations/") {
			orgID := strings.TrimSpace(strings.TrimPrefix(cur, "organizations/"))
			if orgID == "" {
				return nil, nil
			}
			if n, err := strconv.ParseInt(orgID, 10, 64); err == nil && n > 0 {
				return n, nil
			}
			num := store.LabOrganizationNumber(orgID)
			if n, err := strconv.ParseInt(num, 10, 64); err == nil {
				return n, nil
			}
			return nil, nil
		}
		next, ok, err := h.Store.CRMParent(cur)
		if err != nil {
			return nil, err
		}
		if !ok {
			break
		}
		cur = strings.TrimSpace(next)
	}
	return nil, nil
}

func parseDurationSeconds(v string) (int64, bool) {
	v = strings.TrimSpace(v)
	if !strings.HasSuffix(v, "s") {
		return 0, false
	}
	n, err := strconv.ParseFloat(strings.TrimSuffix(v, "s"), 64)
	if err != nil {
		return 0, false
	}
	return int64(n), true
}

func (h *Handler) undeleteServiceAccount(w http.ResponseWriter, r *http.Request, projectID, projectResource, account string) {
	if _, ok := h.require(w, r, "iam.serviceAccounts.undelete", projectResource); !ok {
		return
	}
	sa, ok, err := h.Store.GetDeletedServiceAccountInProject(projectID, account)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Deleted service account does not exist.")
		return
	}
	restored, ok, err := h.Store.UndeleteServiceAccount(sa.Email)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Deleted service account does not exist.")
		return
	}
	writeJSON(w, http.StatusOK, saJSON(restored))
}

// signBlob signs the caller-supplied payload with the separate lab
// service-account signing RSA key (not published in the OIDC JWKS) and returns
// the IAM Credentials projects.serviceAccounts.signBlob response.
func (h *Handler) signBlob(w http.ResponseWriter, r *http.Request, projectResource string, sa store.ServiceAccount) {
	saResource := fmt.Sprintf("projects/%s/serviceAccounts/%s", sa.ProjectID, sa.Email)
	p, ok := h.principal(r)
	if !ok {
		gcperrors.Unauthenticated(w, "")
		return
	}
	allowed, err := h.Authz.EvaluateAny(p.Email, p.IsRoot, "iam.serviceAccounts.signBlob", saResource, projectResource)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !allowed {
		gcperrors.PermissionDenied(w, "")
		return
	}
	if !h.checkVPCSCCredentials(w, p, sa) {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		gcperrors.InvalidArgument(w, "unable to read body")
		return
	}
	var req struct {
		BytesToSign string `json:"bytesToSign"`
		Payload     string `json:"payload"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		gcperrors.InvalidArgument(w, "invalid JSON body")
		return
	}
	b64 := req.BytesToSign
	if b64 == "" {
		b64 = req.Payload
	}
	if b64 == "" {
		gcperrors.InvalidArgument(w, "bytesToSign (or payload) is required")
		return
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		// Accept URL-safe base64 as well.
		raw, err = base64.URLEncoding.DecodeString(b64)
		if err != nil {
			gcperrors.InvalidArgument(w, "bytesToSign must be base64")
			return
		}
	}
	key, err := jwtutil.LabServiceAccountSigningKey()
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	kid := jwtutil.LabServiceAccountSigningKeyID()
	sum := sha256.Sum256(raw)
	sigBytes, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	sig := base64.StdEncoding.EncodeToString(sigBytes)
	writeJSON(w, http.StatusOK, map[string]any{
		"keyId":      kid,
		"signedBlob": sig,
	})
}

// signJwt signs the serialized JWT payload claims with the separate lab
// service-account signing RSA key (not published in the OIDC JWKS). Shape
// matches IAM Credentials projects.serviceAccounts.signJwt.
func (h *Handler) signJwt(w http.ResponseWriter, r *http.Request, projectResource string, sa store.ServiceAccount) {
	saResource := fmt.Sprintf("projects/%s/serviceAccounts/%s", sa.ProjectID, sa.Email)
	p, ok := h.principal(r)
	if !ok {
		gcperrors.Unauthenticated(w, "")
		return
	}
	allowed, err := h.Authz.EvaluateAny(p.Email, p.IsRoot, "iam.serviceAccounts.signJwt", saResource, projectResource)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !allowed {
		gcperrors.PermissionDenied(w, "")
		return
	}
	if !h.checkVPCSCCredentials(w, p, sa) {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		gcperrors.InvalidArgument(w, "unable to read body")
		return
	}
	var req struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		gcperrors.InvalidArgument(w, "invalid JSON body")
		return
	}
	payload := strings.TrimSpace(req.Payload)
	if payload == "" {
		gcperrors.InvalidArgument(w, "payload is required")
		return
	}
	var claims map[string]any
	if err := json.Unmarshal([]byte(payload), &claims); err != nil {
		gcperrors.InvalidArgument(w, "payload must be a serialized JSON object")
		return
	}
	if expRaw, ok := claims["exp"]; ok {
		exp, ok := jsonNumberAsInt64(expRaw)
		if !ok {
			gcperrors.InvalidArgument(w, "exp claim must be an integer unix timestamp")
			return
		}
		now := h.now().Unix()
		if exp < now {
			gcperrors.InvalidArgument(w, "exp claim must not be in the past")
			return
		}
		if exp > now+12*3600 {
			gcperrors.InvalidArgument(w, "exp claim must be within 12 hours")
			return
		}
	}
	key, err := jwtutil.LabServiceAccountSigningKey()
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	kid := jwtutil.LabServiceAccountSigningKeyID()
	signed, err := jwtutil.SignRS256([]byte(payload), key, kid)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"keyId":     kid,
		"signedJwt": signed,
	})
}

func jsonNumberAsInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	case int64:
		return n, true
	case int:
		return int64(n), true
	default:
		return 0, false
	}
}

func (h *Handler) getIamPolicy(w http.ResponseWriter, r *http.Request, projectResource, saResource string) {
	if _, ok := h.require(w, r, "iam.serviceAccounts.getIamPolicy", projectResource); !ok {
		return
	}
	if err := restlab.ValidateOptionalJSONObject(r); err != nil {
		gcperrors.InvalidArgument(w, "invalid JSON body")
		return
	}
	raw, ok, err := h.Store.GetIAMPolicyJSON(saResource)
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

func (h *Handler) setIamPolicy(w http.ResponseWriter, r *http.Request, projectResource, saResource string) {
	if _, ok := h.require(w, r, "iam.serviceAccounts.setIamPolicy", projectResource); !ok {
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
	if err := h.Store.PutIAMPolicyJSON(saResource, *req.Policy); err != nil {
		if restlab.WritePolicyWriteError(w, err) {
			return
		}
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	restlab.WriteStoredPolicy(w, h.Store, saResource)
}

func (h *Handler) testIamPermissions(w http.ResponseWriter, r *http.Request, saResource string) {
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
	granted, err := h.Authz.TestIamPermissions(p.Email, p.IsRoot, saResource, req.Permissions)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if granted == nil {
		granted = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"permissions": granted})
}

func (h *Handler) deleteServiceAccount(w http.ResponseWriter, r *http.Request) {
	projectID := r.PathValue("project")
	account := decodeAccount(r.PathValue("account"))
	resource := "projects/" + projectID
	if _, ok := h.require(w, r, "iam.serviceAccounts.delete", resource); !ok {
		return
	}
	sa, ok, err := h.Store.GetServiceAccountInProject(projectID, account)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Service account does not exist.")
		return
	}
	deleted, err := h.Store.DeleteServiceAccount(sa.Email)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !deleted {
		gcperrors.NotFound(w, "Service account does not exist.")
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("{}"))
}

func (h *Handler) createKey(w http.ResponseWriter, r *http.Request) {
	projectID := r.PathValue("project")
	account := decodeAccount(r.PathValue("account"))
	resource := "projects/" + projectID
	if _, ok := h.require(w, r, "iam.serviceAccountKeys.create", resource); !ok {
		return
	}
	enforced, err := h.Store.IsOrgPolicyConstraintEnforced(resource, store.ConstraintDisableServiceAccountKeyCreation)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if enforced {
		gcperrors.WriteREST(w, http.StatusBadRequest, gcperrors.StatusFailedPrecondition,
			"Service account key creation is disabled by organization policy constraint iam.disableServiceAccountKeyCreation.")
		return
	}
	sa, ok, err := h.Store.GetServiceAccountInProject(projectID, account)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Service account does not exist.")
		return
	}

	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var req struct {
		KeyAlgorithm   string `json:"keyAlgorithm"`
		PrivateKeyType string `json:"privateKeyType"`
	}
	if len(body) > 0 {
		_ = json.Unmarshal(body, &req)
	}
	if req.KeyAlgorithm == "" {
		req.KeyAlgorithm = "KEY_ALG_RSA_2048"
	}
	if req.PrivateKeyType == "" {
		req.PrivateKeyType = "TYPE_GOOGLE_CREDENTIALS_FILE"
	}

	keyID := newKeyID()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	now := h.now()
	validAfter := now.Format(time.RFC3339)
	validBefore := "9999-12-31T23:59:59Z"
	keyName := fmt.Sprintf("projects/%s/serviceAccounts/%s/keys/%s", projectID, sa.Email, keyID)

	cred := map[string]any{
		"type":                        "service_account",
		"project_id":                  projectID,
		"private_key_id":              keyID,
		"private_key":                 pemKey,
		"client_email":                sa.Email,
		"client_id":                   sa.UniqueID,
		"auth_uri":                    "https://accounts.google.com/o/oauth2/auth",
		"token_uri":                   "https://oauth2.googleapis.com/token",
		"auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
		"client_x509_cert_url":        "https://www.googleapis.com/robot/v1/metadata/x509/" + url.PathEscape(sa.Email),
		"universe_domain":             "googleapis.com",
	}
	credJSON, err := json.Marshal(cred)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	sealed, err := h.Store.Seal(credJSON)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if err := h.Store.CreateServiceAccountKey(store.ServiceAccountKey{
		Name:            keyName,
		SAEmail:         sa.Email,
		KeyAlgorithm:    req.KeyAlgorithm,
		PrivateKeyType:  req.PrivateKeyType,
		PrivateKeyData:  sealed,
		ValidAfterTime:  validAfter,
		ValidBeforeTime: validBefore,
		CreatedAt:       now.Format(time.RFC3339Nano),
	}); err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	// PEM alone must not authenticate as Bearer; clients exchange a signed JWT via MountOAuth.

	writeJSON(w, http.StatusOK, map[string]any{
		"name":            keyName,
		"privateKeyType":  req.PrivateKeyType,
		"keyAlgorithm":    req.KeyAlgorithm,
		"privateKeyData":  base64.StdEncoding.EncodeToString(credJSON),
		"validAfterTime":  validAfter,
		"validBeforeTime": validBefore,
		"keyOrigin":       "GOOGLE_PROVIDED",
		"keyType":         "USER_MANAGED",
	})
}

func (h *Handler) listKeys(w http.ResponseWriter, r *http.Request) {
	projectID := r.PathValue("project")
	account := decodeAccount(r.PathValue("account"))
	resource := "projects/" + projectID
	if _, ok := h.require(w, r, "iam.serviceAccountKeys.list", resource); !ok {
		return
	}
	sa, ok, err := h.Store.GetServiceAccountInProject(projectID, account)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Service account does not exist.")
		return
	}
	pageSize := 0
	if v := r.URL.Query().Get("pageSize"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			gcperrors.InvalidArgument(w, "invalid pageSize")
			return
		}
		pageSize = n
	}
	keys, next, err := h.Store.ListServiceAccountKeysPage(sa.Email, pageSize, r.URL.Query().Get("pageToken"))
	if err != nil {
		if strings.Contains(err.Error(), "pageToken") {
			gcperrors.InvalidArgument(w, err.Error())
			return
		}
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		out = append(out, keyMetaJSON(k))
	}
	resp := map[string]any{"keys": out}
	if next != "" {
		resp["nextPageToken"] = next
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) getKey(w http.ResponseWriter, r *http.Request) {
	projectID := r.PathValue("project")
	account := decodeAccount(r.PathValue("account"))
	keyID := r.PathValue("key")
	resource := "projects/" + projectID
	if _, ok := h.require(w, r, "iam.serviceAccountKeys.get", resource); !ok {
		return
	}
	sa, ok, err := h.Store.GetServiceAccountInProject(projectID, account)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Service account does not exist.")
		return
	}
	name := fmt.Sprintf("projects/%s/serviceAccounts/%s/keys/%s", projectID, sa.Email, keyID)
	k, ok, err := h.Store.GetServiceAccountKey(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Key does not exist.")
		return
	}
	writeJSON(w, http.StatusOK, keyMetaJSON(k))
}

func (h *Handler) deleteKey(w http.ResponseWriter, r *http.Request) {
	projectID := r.PathValue("project")
	account := decodeAccount(r.PathValue("account"))
	keyID := r.PathValue("key")
	resource := "projects/" + projectID
	if _, ok := h.require(w, r, "iam.serviceAccountKeys.delete", resource); !ok {
		return
	}
	sa, ok, err := h.Store.GetServiceAccountInProject(projectID, account)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Service account does not exist.")
		return
	}
	name := fmt.Sprintf("projects/%s/serviceAccounts/%s/keys/%s", projectID, sa.Email, keyID)
	deleted, err := h.Store.DeleteServiceAccountKey(name)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !deleted {
		gcperrors.NotFound(w, "Key does not exist.")
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("{}"))
}

func saJSON(sa store.ServiceAccount) map[string]any {
	return map[string]any{
		"name":        fmt.Sprintf("projects/%s/serviceAccounts/%s", sa.ProjectID, sa.Email),
		"projectId":   sa.ProjectID,
		"uniqueId":    sa.UniqueID,
		"email":       sa.Email,
		"displayName": sa.DisplayName,
		"disabled":    sa.Disabled,
		"etag":        saEtag(sa),
	}
}

func saEtag(sa store.ServiceAccount) string {
	sum := sha256.Sum256([]byte(sa.ProjectID + "\x00" + sa.Email + "\x00" + sa.UniqueID + "\x00" + sa.DisplayName))
	return base64.RawURLEncoding.EncodeToString(sum[:8])
}

func keyMetaJSON(k store.ServiceAccountKey) map[string]any {
	return map[string]any{
		"name":            k.Name,
		"keyAlgorithm":    k.KeyAlgorithm,
		"validAfterTime":  k.ValidAfterTime,
		"validBeforeTime": k.ValidBeforeTime,
		"keyOrigin":       "GOOGLE_PROVIDED",
		"keyType":         "USER_MANAGED",
	}
}

func decodeAccount(v string) string {
	if u, err := url.PathUnescape(v); err == nil {
		return u
	}
	return v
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

func validAccountID(id string) bool {
	if len(id) < 6 || len(id) > 30 {
		return false
	}
	if id[0] < 'a' || id[0] > 'z' {
		return false
	}
	for i := 1; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
		if !ok {
			return false
		}
	}
	last := id[len(id)-1]
	return (last >= 'a' && last <= 'z') || (last >= '0' && last <= '9')
}

func newUniqueID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	n := uint64(b[0])<<56 | uint64(b[1])<<48 | uint64(b[2])<<40 | uint64(b[3])<<32 |
		uint64(b[4])<<24 | uint64(b[5])<<16 | uint64(b[6])<<8 | uint64(b[7])
	return fmt.Sprintf("%d", 1_000_000_000_000_000_000+n%8_000_000_000_000_000_000)
}

func newKeyID() string {
	var b [20]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func newAccessToken() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return "ngsa_" + hex.EncodeToString(b[:])
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
