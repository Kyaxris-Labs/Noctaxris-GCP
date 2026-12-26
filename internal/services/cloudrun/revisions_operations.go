package cloudrun

import (
	"crypto/sha1"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/gcperrors"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

const serviceResponseType = "type.googleapis.com/google.cloud.run.v2.Service"

func (s *Service) listOperations(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	if err := s.require(p, "run.services.list", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	services, err := s.Store.ListRunServices(project, location)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	ops := make([]map[string]any, 0, len(services))
	for _, svc := range services {
		ops = append(ops, completedServiceOperation(project, location, "create-"+svc.ServiceID, r.Host, svc))
	}
	writeJSON(w, http.StatusOK, map[string]any{"operations": ops})
}

func (s *Service) getOperation(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	opID := r.PathValue("operation")
	if err := s.require(p, "run.services.get", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	serviceID := operationServiceID(opID)
	if serviceID == "" {
		gcperrors.NotFound(w, "Operation not found")
		return
	}
	svc, ok, err := s.Store.GetRunService(serviceName(project, location, serviceID))
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Operation not found")
		return
	}
	writeJSON(w, http.StatusOK, completedServiceOperation(project, location, opID, r.Host, svc))
}

func operationServiceID(opID string) string {
	for _, prefix := range []string{"create-", "update-", "delete-"} {
		if strings.HasPrefix(opID, prefix) {
			rest := strings.TrimPrefix(opID, prefix)
			if rest != "" && !strings.ContainsAny(rest, "/:") {
				return rest
			}
		}
	}
	return ""
}

func completedServiceOperation(project, location, opID, host string, svc store.RunService) map[string]any {
	op := map[string]any{
		"name": fmt.Sprintf("projects/%s/locations/%s/operations/%s", project, location, opID),
		"done": true,
	}
	if svc.Name != "" {
		resp := toServiceJSONWithHost(svc, host)
		resp["@type"] = serviceResponseType
		op["response"] = resp
		op["metadata"] = map[string]any{
			"@type": "type.googleapis.com/google.cloud.run.v2.Service",
			"name":  svc.Name,
		}
	}
	return op
}

func (s *Service) getRevision(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	location := r.PathValue("location")
	serviceID, action := splitAction(r.PathValue("service"))
	if action != "" {
		gcperrors.NotFound(w, "Revision not found")
		return
	}
	revision := r.PathValue("revision")
	if err := s.require(p, "run.revisions.get", project); err != nil {
		writeAuthzErr(w, err)
		return
	}
	svcName := serviceName(project, location, serviceID)
	if _, ok, err := s.Store.GetRunService(svcName); err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	} else if !ok {
		gcperrors.NotFound(w, "Service not found")
		return
	}
	rev, ok, err := s.Store.GetRunRevision(svcName + "/revisions/" + revision)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok || rev.ServiceName != svcName {
		gcperrors.NotFound(w, "Revision not found")
		return
	}
	writeJSON(w, http.StatusOK, revisionJSON(rev))
}

func revisionJSON(rev store.RunRevision) map[string]any {
	var tpl map[string]any
	_ = json.Unmarshal([]byte(rev.TemplateJSON), &tpl)
	if tpl == nil {
		tpl = map[string]any{}
	}
	clean, _ := sanitizeRevisionValue(tpl).(map[string]any)
	if clean == nil {
		clean = map[string]any{}
	}
	return map[string]any{
		"name":               rev.Name,
		"uid":                stableRevisionUID(rev.Name),
		"createTime":         rev.CreatedAt,
		"updateTime":         rev.CreatedAt,
		"generation":         strconv.FormatInt(rev.Generation, 10),
		"containers":         containersFromTemplate(clean),
		"service":            rev.ServiceName,
		"reconciling":        false,
		"observedGeneration": strconv.FormatInt(rev.Generation, 10),
		"conditions": []map[string]any{
			{"type": "Ready", "state": "CONDITION_SUCCEEDED", "message": "Revision is ready"},
		},
	}
}

func sanitizeRevisionValue(v any) any {
	switch typed := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, val := range typed {
			if isLabTemplateField(key) {
				continue
			}
			out[key] = sanitizeRevisionValue(val)
		}
		return out
	case []any:
		out := make([]any, 0, len(typed))
		for _, item := range typed {
			out = append(out, sanitizeRevisionValue(item))
		}
		return out
	default:
		return v
	}
}

func stableRevisionUID(name string) string {
	sum := sha1.Sum([]byte(name))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
