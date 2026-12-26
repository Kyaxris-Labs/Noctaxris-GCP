package accesscontextmanager

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/gcperrors"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/restlab"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

func (s *Service) accessPolicyForLevels(w http.ResponseWriter, r *http.Request) (store.AccessPolicy, string, bool) {
	policyID := r.PathValue("policy")
	policyName := store.AccessPolicyResourceName(policyID)
	pol, ok, err := s.Store.GetAccessPolicy(policyName)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return store.AccessPolicy{}, "", false
	}
	if !ok {
		gcperrors.NotFound(w, "access policy not found")
		return store.AccessPolicy{}, "", false
	}
	return pol, policyID, true
}

func (s *Service) levelMapLocked(policyID string) map[string]map[string]any {
	if s.accessLevels == nil {
		s.accessLevels = map[string]map[string]map[string]any{}
	}
	levels := s.accessLevels[policyID]
	if levels == nil {
		levels = map[string]map[string]any{}
		s.accessLevels[policyID] = levels
	}
	return levels
}

func (s *Service) listAccessLevels(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	pol, policyID, ok := s.accessPolicyForLevels(w, r)
	if !ok {
		return
	}
	if err := s.require(p, "accesscontextmanager.accessLevels.list", authzResource(pol.Parent)); err != nil {
		writeAuthzErr(w, err)
		return
	}
	offset, limit, perr := restlab.ParsePageParams(r, 100, 1000)
	if perr != nil {
		gcperrors.InvalidArgument(w, perr.Error())
		return
	}
	s.mu.Lock()
	levels := map[string]map[string]any{}
	for id, item := range s.levelMapLocked(policyID) {
		copied := make(map[string]any, len(item))
		for k, v := range item {
			copied[k] = v
		}
		levels[id] = copied
	}
	s.mu.Unlock()
	ids := make([]string, 0, len(levels))
	for id := range levels {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	items := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		items = append(items, levels[id])
	}
	page, next := restlab.PageSlice(items, offset, limit)
	out := map[string]any{"accessLevels": page}
	if next != "" {
		out["nextPageToken"] = next
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Service) getAccessLevel(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	pol, policyID, ok := s.accessPolicyForLevels(w, r)
	if !ok {
		return
	}
	if err := s.require(p, "accesscontextmanager.accessLevels.get", authzResource(pol.Parent)); err != nil {
		writeAuthzErr(w, err)
		return
	}
	id := r.PathValue("level")
	s.mu.Lock()
	level, found := s.levelMapLocked(policyID)[id]
	var copied map[string]any
	if found {
		copied = make(map[string]any, len(level))
		for k, v := range level {
			copied[k] = v
		}
	}
	s.mu.Unlock()
	if !found {
		gcperrors.NotFound(w, "access level not found")
		return
	}
	writeJSON(w, http.StatusOK, copied)
}

func (s *Service) createAccessLevel(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	pol, policyID, ok := s.accessPolicyForLevels(w, r)
	if !ok {
		return
	}
	if err := s.require(p, "accesscontextmanager.accessLevels.create", authzResource(pol.Parent)); err != nil {
		writeAuthzErr(w, err)
		return
	}
	body, err := decodeBody(r)
	if err != nil {
		gcperrors.InvalidArgument(w, "invalid JSON body")
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("accessLevelId"))
	if id == "" {
		if n, _ := body["name"].(string); n != "" {
			parts := strings.Split(n, "/")
			id = parts[len(parts)-1]
		}
	}
	if id == "" || strings.Contains(id, "/") {
		gcperrors.InvalidArgument(w, "accessLevelId is required")
		return
	}
	name := store.AccessPolicyResourceName(policyID) + "/accessLevels/" + id
	now := time.Now().UTC().Format(time.RFC3339Nano)
	level := map[string]any{}
	for k, v := range body {
		if k == "name" || k == "etag" || k == "createTime" || k == "updateTime" {
			continue
		}
		level[k] = v
	}
	level["name"] = name
	level["etag"] = "ACAB"
	level["createTime"] = now
	level["updateTime"] = now
	s.mu.Lock()
	levels := s.levelMapLocked(policyID)
	if _, exists := levels[id]; exists {
		s.mu.Unlock()
		gcperrors.WriteREST(w, http.StatusConflict, gcperrors.StatusAlreadyExists, "access level already exists")
		return
	}
	levels[id] = level
	s.mu.Unlock()
	writeDoneOperation(w, name+"/operations/create", level)
}

func (s *Service) patchAccessLevel(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	pol, policyID, ok := s.accessPolicyForLevels(w, r)
	if !ok {
		return
	}
	if err := s.require(p, "accesscontextmanager.accessLevels.update", authzResource(pol.Parent)); err != nil {
		writeAuthzErr(w, err)
		return
	}
	id := r.PathValue("level")
	body, err := decodeBody(r)
	if err != nil {
		gcperrors.InvalidArgument(w, "invalid JSON body")
		return
	}
	mask := r.URL.Query().Get("updateMask")
	fieldEnabled := func(field string) bool {
		return mask == "" || fieldInMask(mask, field)
	}
	s.mu.Lock()
	levels := s.levelMapLocked(policyID)
	existing, found := levels[id]
	if !found {
		s.mu.Unlock()
		gcperrors.NotFound(w, "access level not found")
		return
	}
	updated := make(map[string]any, len(existing))
	for k, v := range existing {
		updated[k] = v
	}
	for _, field := range []string{"title", "description", "basic", "custom"} {
		if !fieldEnabled(field) {
			continue
		}
		if value, ok := body[field]; ok {
			updated[field] = value
		}
	}
	updated["etag"] = "ACAB"
	updated["updateTime"] = time.Now().UTC().Format(time.RFC3339Nano)
	levels[id] = updated
	copied := make(map[string]any, len(updated))
	for k, v := range updated {
		copied[k] = v
	}
	s.mu.Unlock()
	writeDoneOperation(w, store.AccessPolicyResourceName(policyID)+"/accessLevels/"+id+"/operations/patch", copied)
}

func (s *Service) deleteAccessLevel(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	pol, policyID, ok := s.accessPolicyForLevels(w, r)
	if !ok {
		return
	}
	if err := s.require(p, "accesscontextmanager.accessLevels.delete", authzResource(pol.Parent)); err != nil {
		writeAuthzErr(w, err)
		return
	}
	id := r.PathValue("level")
	s.mu.Lock()
	levels := s.levelMapLocked(policyID)
	if _, found := levels[id]; !found {
		s.mu.Unlock()
		gcperrors.NotFound(w, "access level not found")
		return
	}
	delete(levels, id)
	s.mu.Unlock()
	writeDoneOperation(w, store.AccessPolicyResourceName(policyID)+"/accessLevels/"+id+"/operations/delete", map[string]any{"@type": "type.googleapis.com/google.protobuf.Empty"})
}

func transportLevelJSON(raw string) map[string]any {
	var out map[string]any
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}
