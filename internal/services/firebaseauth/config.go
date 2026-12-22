package firebaseauth

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/gcperrors"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
)

func identityPlatformConfigJSON(project string, disabled bool) map[string]any {
	cfg := map[string]any{
		"name": "projects/" + project + "/config",
	}
	if disabled {
		cfg["client"] = map[string]any{
			"permissions": map[string]any{
				"disabledUserSignup": true,
			},
		}
	}
	return cfg
}

func (s *Service) getIdentityPlatformConfig(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := strings.TrimSpace(r.PathValue("project"))
	if err := s.require(p, "firebaseauth.configs.get", project); err != nil {
		writeAuthz(w, err)
		return
	}
	cfg, _, err := s.Store.GetIdentityPlatformConfig(project)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, identityPlatformConfigJSON(project, cfg.DisabledUserSignup))
}

func (s *Service) patchIdentityPlatformConfig(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := strings.TrimSpace(r.PathValue("project"))
	if err := s.require(p, "firebaseauth.configs.update", project); err != nil {
		writeAuthz(w, err)
		return
	}
	var body struct {
		Client *struct {
			Permissions *struct {
				DisabledUserSignup *bool `json:"disabledUserSignup"`
			} `json:"permissions"`
		} `json:"client"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		gcperrors.InvalidArgument(w, "invalid JSON body")
		return
	}
	var disabled *bool
	if body.Client != nil && body.Client.Permissions != nil {
		disabled = body.Client.Permissions.DisabledUserSignup
	}
	cfg, err := s.Store.UpsertIdentityPlatformConfig(project, disabled)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, identityPlatformConfigJSON(project, cfg.DisabledUserSignup))
}