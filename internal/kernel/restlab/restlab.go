// Package restlab provides shared REST authn/authz helpers for lab service handlers.
package restlab

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/gcperrors"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

// handleFuncOnceKeys tracks patterns already registered per ServeMux so shared
// lab paths (for example location Operations.get) can be claimed by the first
// service without panicking on a second Mount.
var (
	handleFuncOnceMu   sync.Mutex
	handleFuncOnceKeys = map[string]struct{}{}
)

// ServiceUsageChecker looks up whether a project API is ENABLED.
type ServiceUsageChecker interface {
	IsServiceEnabled(projectID, serviceName string) (bool, error)
}

// PrincipalFrom extracts an authenticated principal from the request.
type PrincipalFrom = func(*http.Request) (authn.Principal, bool)

// Handler is an HTTP handler that receives an authenticated principal.
type Handler = func(w http.ResponseWriter, r *http.Request, p authn.Principal)

// ErrDenied is returned by Require/Evaluate when the principal lacks permission.
var ErrDenied = fmt.Errorf("permission denied")

// WritePolicyWriteError maps an IAM policy write error to its Google REST
// error shape. It reports true when the error was handled.
func WritePolicyWriteError(w http.ResponseWriter, err error) bool {
	if errors.Is(err, store.ErrIAMPolicyEtagMismatch) {
		gcperrors.WriteREST(w, http.StatusConflict, gcperrors.StatusAborted,
			"There were concurrent policy changes. Please retry the whole read-modify-write with exponential backoff.")
		return true
	}
	return false
}

// WriteStoredPolicy writes the persisted IAM policy document (including the
// rotated etag) as the setIamPolicy response.
func WriteStoredPolicy(w http.ResponseWriter, st *store.Store, resource string) {
	raw, ok, err := st.GetIAMPolicyJSON(resource)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		raw = []byte(`{"bindings":[],"etag":"ACAB"}`)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// ValidateOptionalJSONObject accepts an empty request body or a JSON object.
// IAM read methods take an optional GetIamPolicyRequest body and reject
// malformed JSON.
func ValidateOptionalJSONObject(r *http.Request) error {
	if r == nil || r.Body == nil {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil
	}
	var obj map[string]any
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return err
	}
	return nil
}

// ParsePageParams parses Google-style pageSize/pageToken query params.
func ParsePageParams(r *http.Request, defaultLimit, maxLimit int) (offset, limit int, err error) {
	limit = defaultLimit
	if r == nil {
		return 0, limit, nil
	}
	q := r.URL.Query()
	if raw := strings.TrimSpace(q.Get("pageSize")); raw != "" {
		n, perr := strconv.Atoi(raw)
		if perr != nil || n < 0 || n > maxLimit {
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

// PageSlice returns one page and an opaque nextPageToken when more items remain.
func PageSlice[T any](items []T, offset, limit int) ([]T, string) {
	if offset >= len(items) {
		return []T{}, ""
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

// Wrap returns an http.HandlerFunc that requires authentication via principalFrom.
func Wrap(principalFrom PrincipalFrom, h Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := principalFrom(r)
		if !ok {
			gcperrors.Unauthenticated(w, "")
			return
		}
		h(w, r, p)
	}
}

// HandleFuncOnce registers pattern on mux only once per process for that mux.
// Later callers with the same mux+pattern are no-ops (first handler wins).
func HandleFuncOnce(mux *http.ServeMux, pattern string, handler http.HandlerFunc) {
	key := fmt.Sprintf("%p\n%s", mux, pattern)
	handleFuncOnceMu.Lock()
	defer handleFuncOnceMu.Unlock()
	if _, ok := handleFuncOnceKeys[key]; ok {
		return
	}
	handleFuncOnceKeys[key] = struct{}{}
	mux.HandleFunc(pattern, handler)
}

// Evaluate checks permission on resource and returns ErrDenied when denied.
func Evaluate(eval *authz.Evaluator, p authn.Principal, permission, resource string) error {
	ok, err := eval.Evaluate(p.Email, p.IsRoot, permission, resource)
	if err != nil {
		return err
	}
	if !ok {
		return ErrDenied
	}
	return nil
}

// Require checks permission on projects/{projectID} and returns ErrDenied when denied.
func Require(eval *authz.Evaluator, p authn.Principal, permission, projectID string) error {
	return Evaluate(eval, p, permission, "projects/"+projectID)
}

// WriteJSON writes v as a JSON response with the given status code.
func WriteJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteAuthzErr writes PermissionDenied for ErrDenied, otherwise Internal.
func WriteAuthzErr(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrDenied) {
		gcperrors.PermissionDenied(w, "")
		return
	}
	gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
}

// ServiceDisabledMessage is the FailedPrecondition text when an API is DISABLED.
func ServiceDisabledMessage(serviceName string) string {
	return fmt.Sprintf("Service %s is disabled for this project.", serviceName)
}

// CheckServiceEnabled returns nil when the API is ENABLED.
// When DISABLED it returns store.ErrServiceDisabled wrapped with the service name.
func CheckServiceEnabled(st ServiceUsageChecker, projectID, serviceName string) error {
	enabled, err := st.IsServiceEnabled(projectID, serviceName)
	if err != nil {
		return err
	}
	if !enabled {
		return fmt.Errorf("%w: %s", store.ErrServiceDisabled, serviceName)
	}
	return nil
}

// RequireServiceEnabled writes FailedPrecondition when the API is DISABLED (or Internal on lookup error).
// Returns false when the handler should stop.
func RequireServiceEnabled(w http.ResponseWriter, st ServiceUsageChecker, projectID, serviceName string) bool {
	err := CheckServiceEnabled(st, projectID, serviceName)
	if err == nil {
		return true
	}
	if errors.Is(err, store.ErrServiceDisabled) {
		gcperrors.WriteREST(w, http.StatusBadRequest, gcperrors.StatusFailedPrecondition, ServiceDisabledMessage(serviceName))
		return false
	}
	gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
	return false
}

// VPCSCChecker evaluates optional VPC Service Controls perimeter membership.
type VPCSCChecker interface {
	VPCSCDenyCrossPerimeter(fromProject, toProject, service string) error
}

// PrincipalProjectResolver maps a principal email to a lab project id for VPC-SC.
type PrincipalProjectResolver interface {
	ProjectIDFromPrincipalEmail(email string) (string, error)
}

// CheckVPCSC returns store.ErrVPCSCPerimeter when the call is denied.
// Root principals skip. Enforce-off is a no-op inside VPCSCDenyCrossPerimeter.
func CheckVPCSC(st VPCSCChecker, fromProject, toProject, service string) error {
	if st == nil {
		return nil
	}
	return st.VPCSCDenyCrossPerimeter(fromProject, toProject, service)
}

// RequireVPCSC writes PermissionDenied when the perimeter check denies.
// Returns false when the handler should stop.
func RequireVPCSC(w http.ResponseWriter, st VPCSCChecker, fromProject, toProject, service string) bool {
	err := CheckVPCSC(st, fromProject, toProject, service)
	if err == nil {
		return true
	}
	if errors.Is(err, store.ErrVPCSCPerimeter) {
		gcperrors.PermissionDenied(w, err.Error())
		return false
	}
	gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
	return false
}

// CheckVPCSCPrincipal resolves the caller's project and runs CheckVPCSC.
// Root and enforce-off skip (nil). Lookup errors are returned as-is.
func CheckVPCSCPrincipal(st interface {
	VPCSCChecker
	PrincipalProjectResolver
}, p authn.Principal, toProject, service string) error {
	if st == nil || p.IsRoot || !store.VPCSCEnforceEnabled() {
		return nil
	}
	from, err := st.ProjectIDFromPrincipalEmail(p.Email)
	if err != nil {
		return err
	}
	return CheckVPCSC(st, from, toProject, service)
}

// RequireVPCSCPrincipal resolves the caller's project and runs RequireVPCSC.
// Root skips. Missing Store/resolver fails closed with PermissionDenied when enforce is on
// only after a successful project resolution error path writes Internal.
func RequireVPCSCPrincipal(w http.ResponseWriter, st interface {
	VPCSCChecker
	PrincipalProjectResolver
}, p authn.Principal, toProject, service string) bool {
	err := CheckVPCSCPrincipal(st, p, toProject, service)
	if err == nil {
		return true
	}
	if errors.Is(err, store.ErrVPCSCPerimeter) {
		gcperrors.PermissionDenied(w, err.Error())
		return false
	}
	gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
	return false
}

// ProjectAPIGateStore is Service Usage + VPC-SC for project-scoped create paths.
type ProjectAPIGateStore interface {
	ServiceUsageChecker
	VPCSCChecker
	PrincipalProjectResolver
}

// CheckProjectAPIGates returns Service Usage then VPC-SC errors (no HTTP write).
// Use from gRPC handlers; REST should prefer RequireProjectAPIGates.
func CheckProjectAPIGates(st ProjectAPIGateStore, p authn.Principal, projectID, serviceName string) error {
	if err := CheckServiceEnabled(st, projectID, serviceName); err != nil {
		return err
	}
	return CheckVPCSCPrincipal(st, p, projectID, serviceName)
}

// RequireProjectAPIGates enforces Service Usage then VPC-SC for a project API.
// Returns false when the handler should stop.
func RequireProjectAPIGates(w http.ResponseWriter, st ProjectAPIGateStore, p authn.Principal, projectID, serviceName string) bool {
	err := CheckProjectAPIGates(st, p, projectID, serviceName)
	if err == nil {
		return true
	}
	if errors.Is(err, store.ErrServiceDisabled) {
		gcperrors.WriteREST(w, http.StatusBadRequest, gcperrors.StatusFailedPrecondition, ServiceDisabledMessage(serviceName))
		return false
	}
	if errors.Is(err, store.ErrVPCSCPerimeter) {
		gcperrors.PermissionDenied(w, err.Error())
		return false
	}
	gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
	return false
}
