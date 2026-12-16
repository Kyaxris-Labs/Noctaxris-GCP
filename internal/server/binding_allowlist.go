package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/gcperrors"
)

const iamBindingAllowlistPath = "/_noctaxris-gcp/lab/iamBindingAllowlist"

func (s *Server) handleIAMBindingAllowlist(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.LabStandalone {
		http.NotFound(w, r)
		return
	}
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		gcperrors.Unauthenticated(w, "")
		return
	}
	if !p.IsRoot {
		gcperrors.PermissionDenied(w, "Binding allowlist registration requires the root bearer token.")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		gcperrors.InvalidArgument(w, "unable to read body")
		return
	}
	var req struct {
		Resource string   `json:"resource"`
		Members  []string `json:"members"`
		Clear    bool     `json:"clear"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		gcperrors.InvalidArgument(w, "invalid JSON body")
		return
	}
	resource := strings.TrimSpace(req.Resource)
	if resource == "" || !strings.HasPrefix(resource, "projects/") || strings.Contains(resource, "..") {
		gcperrors.InvalidArgument(w, "resource must be a project resource name")
		return
	}
	if req.Clear {
		if err := s.store.ClearIAMBindingAllowlist(resource); err != nil {
			gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, "unable to clear the binding allowlist")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"resource": resource, "cleared": true})
		return
	}
	if err := s.store.ReplaceIAMBindingAllowlist(resource, req.Members); err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, "unable to store the binding allowlist")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"resource": resource, "members": len(req.Members)})
}
