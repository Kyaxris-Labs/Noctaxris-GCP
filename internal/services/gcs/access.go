package gcs

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/gcperrors"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

const aclRolesBucket = "OWNER,READER,WRITER"
const aclRolesObject = "OWNER,READER"

// getProjectServiceAccount serves the Cloud Storage project service agent.
func (h *Handler) getProjectServiceAccount(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	if _, ok := h.requireStorage(w, r, "storage.buckets.list", "", project); !ok {
		return
	}
	number := store.LabProjectNumber(project)
	writeJSON(w, http.StatusOK, map[string]any{
		"kind":          "storage#serviceAccount",
		"email_address": fmt.Sprintf("service-%s@gs-project-accounts.iam.gserviceaccount.com", number),
	})
}

// handleObjectACLIfPresent routes /o/{object}/acl operations that would
// otherwise be captured as part of the {object...} wildcard.
func (h *Handler) handleObjectACLIfPresent(w http.ResponseWriter, r *http.Request) bool {
	object, entity, ok := parseObjectACLPath(r)
	if !ok {
		return false
	}
	h.serveObjectACL(w, r, r.PathValue("bucket"), object, entity)
	return true
}

func parseObjectACLPath(r *http.Request) (object, entity string, ok bool) {
	raw := r.URL.EscapedPath()
	const prefix = "/storage/v1/b/"
	if !strings.HasPrefix(raw, prefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(raw, prefix)
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return "", "", false
	}
	afterBucket := rest[slash+1:]
	if !strings.HasPrefix(afterBucket, "o/") {
		return "", "", false
	}
	tail := strings.TrimPrefix(afterBucket, "o/")
	var rawObject, rawEntity string
	if strings.HasSuffix(tail, "/acl") {
		rawObject = strings.TrimSuffix(tail, "/acl")
	} else if idx := strings.LastIndex(tail, "/acl/"); idx >= 0 {
		rawObject = tail[:idx]
		rawEntity = tail[idx+len("/acl/"):]
	} else {
		return "", "", false
	}
	if rawObject == "" {
		return "", "", false
	}
	object, err := url.PathUnescape(rawObject)
	if err != nil || object == "" {
		return "", "", false
	}
	if rawEntity != "" {
		entity, err = url.PathUnescape(rawEntity)
		if err != nil || entity == "" {
			return "", "", false
		}
	}
	return object, entity, true
}

func (h *Handler) putObjectACLOrMethod(w http.ResponseWriter, r *http.Request) {
	if h.handleObjectACLIfPresent(w, r) {
		return
	}
	w.Header().Set("Allow", "GET, PATCH, DELETE, POST")
	gcperrors.WriteREST(w, http.StatusMethodNotAllowed, gcperrors.StatusInvalidArgument, "Method not allowed.")
}

func (h *Handler) bucketACL(w http.ResponseWriter, r *http.Request) {
	h.serveACL(w, r, false, r.PathValue("bucket"), "", r.PathValue("entity"))
}

func (h *Handler) serveObjectACL(w http.ResponseWriter, r *http.Request, bucket, object, entity string) {
	h.serveACL(w, r, true, bucket, object, entity)
}

type aclBackend interface {
	list() ([]store.GCSACLEntry, error)
	get(entity string) (string, bool, error)
	insert(entity, role string) error
	set(entity, role string) (bool, error)
	remove(entity string) (bool, error)
}

type storeACLBackend struct {
	st          *store.Store
	objectLevel bool
	bucket      string
	object      string
}

func (b storeACLBackend) list() ([]store.GCSACLEntry, error) {
	if b.objectLevel {
		return b.st.ListObjectACLEntries(b.bucket, b.object)
	}
	return b.st.ListBucketACLEntries(b.bucket)
}

func (b storeACLBackend) get(entity string) (string, bool, error) {
	if b.objectLevel {
		return b.st.GetObjectACLEntry(b.bucket, b.object, entity)
	}
	return b.st.GetBucketACLEntry(b.bucket, entity)
}

func (b storeACLBackend) insert(entity, role string) error {
	if b.objectLevel {
		return b.st.InsertObjectACLEntry(b.bucket, b.object, entity, role)
	}
	return b.st.InsertBucketACLEntry(b.bucket, entity, role)
}

func (b storeACLBackend) set(entity, role string) (bool, error) {
	if b.objectLevel {
		return b.st.SetObjectACLEntry(b.bucket, b.object, entity, role)
	}
	return b.st.SetBucketACLEntry(b.bucket, entity, role)
}

func (b storeACLBackend) remove(entity string) (bool, error) {
	if b.objectLevel {
		return b.st.DeleteObjectACLEntry(b.bucket, b.object, entity)
	}
	return b.st.DeleteBucketACLEntry(b.bucket, entity)
}

// memoryACLBackend preserves the process-local ACL map for callers that do
// not provide a Store-backed ACL path.
type memoryACLBackend struct {
	h           *Handler
	objectLevel bool
	bucket      string
	object      string
	b           *store.Bucket
	obj         *store.ObjectMeta
}

func (m *memoryACLBackend) entriesLocked() map[string]map[string]any {
	storeMap := m.h.bucketACLs
	if m.objectLevel {
		storeMap = m.h.objectACLs
	}
	if storeMap == nil {
		storeMap = map[string]map[string]map[string]any{}
		if m.objectLevel {
			m.h.objectACLs = storeMap
		} else {
			m.h.bucketACLs = storeMap
		}
	}
	key := aclKey(m.bucket, m.object)
	entries := storeMap[key]
	if entries == nil {
		entries = defaultACLEntries(m.b, m.obj)
		storeMap[key] = entries
	}
	return entries
}

func (m *memoryACLBackend) list() ([]store.GCSACLEntry, error) {
	m.h.aclMu.Lock()
	defer m.h.aclMu.Unlock()
	entries := m.entriesLocked()
	out := make([]store.GCSACLEntry, 0, len(entries))
	for entity, item := range entries {
		role, _ := item["role"].(string)
		out = append(out, store.GCSACLEntry{Entity: entity, Role: role})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Entity < out[j].Entity })
	return out, nil
}

func (m *memoryACLBackend) get(entity string) (string, bool, error) {
	m.h.aclMu.Lock()
	defer m.h.aclMu.Unlock()
	entries := m.entriesLocked()
	item, found := entries[entity]
	if !found {
		return "", false, nil
	}
	role, _ := item["role"].(string)
	return role, true, nil
}

func (m *memoryACLBackend) insert(entity, role string) error {
	m.h.aclMu.Lock()
	defer m.h.aclMu.Unlock()
	entries := m.entriesLocked()
	if _, exists := entries[entity]; exists {
		return store.ErrGCSACLEntryExists
	}
	entries[entity] = map[string]any{"role": role}
	return nil
}

func (m *memoryACLBackend) set(entity, role string) (bool, error) {
	m.h.aclMu.Lock()
	defer m.h.aclMu.Unlock()
	entries := m.entriesLocked()
	if _, exists := entries[entity]; !exists {
		return false, nil
	}
	entries[entity] = map[string]any{"role": role}
	return true, nil
}

func (m *memoryACLBackend) remove(entity string) (bool, error) {
	m.h.aclMu.Lock()
	defer m.h.aclMu.Unlock()
	entries := m.entriesLocked()
	if _, exists := entries[entity]; !exists {
		return false, nil
	}
	delete(entries, entity)
	return true, nil
}

func writeACLError(w http.ResponseWriter, bucket, object string, err error) {
	switch {
	case errors.Is(err, store.ErrGCSACLEntryExists):
		gcperrors.WriteREST(w, http.StatusConflict, gcperrors.StatusAlreadyExists, "ACL entry already exists")
	case errors.Is(err, store.ErrGCSACLEntryNotFound):
		gcperrors.NotFound(w, "ACL entry not found")
	case errors.Is(err, store.ErrGCSACLBucketNotFound):
		gcperrors.NotFound(w, "bucket not found")
	case errors.Is(err, store.ErrGCSACLObjectNotFound):
		gcperrors.NotFound(w, "No such object: "+bucket+"/"+object)
	default:
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, "internal error")
	}
}

func (h *Handler) serveACL(w http.ResponseWriter, r *http.Request, objectLevel bool, bucket, object, entity string) {
	b, ok, err := h.Store.GetBucket(bucket)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, "internal error")
		return
	}
	if !ok {
		gcperrors.NotFound(w, "bucket not found")
		return
	}
	permission := "storage.buckets.getIamPolicy"
	if objectLevel {
		permission = "storage.objects.getIamPolicy"
	}
	if r.Method != http.MethodGet {
		if objectLevel {
			permission = "storage.objects.setIamPolicy"
		} else {
			permission = "storage.buckets.setIamPolicy"
		}
	}
	if _, aok := h.requireStorage(w, r, permission, b.Name, b.ProjectID); !aok {
		return
	}
	var obj *store.ObjectMeta
	if objectLevel {
		found, ok, err := h.Store.GetObject(bucket, object, 0)
		if err != nil {
			gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, "internal error")
			return
		}
		if !ok {
			gcperrors.NotFound(w, "No such object: "+bucket+"/"+object)
			return
		}
		obj = found
	}

	var backend aclBackend
	if h.Store != nil {
		backend = storeACLBackend{st: h.Store, objectLevel: objectLevel, bucket: bucket, object: object}
	} else {
		backend = &memoryACLBackend{
			h: h, objectLevel: objectLevel, bucket: bucket, object: object, b: b, obj: obj,
		}
	}

	aclEntry := func(entity, role string) map[string]any {
		kind := "storage#bucketAccessControl"
		id := bucket + "/" + entity
		basePath := "/storage/v1/b/" + url.PathEscape(bucket)
		if objectLevel {
			kind = "storage#objectAccessControl"
			gen := int64(0)
			if obj != nil {
				gen = obj.Generation
			}
			id = fmt.Sprintf("%s/%s/%d/%s", bucket, object, gen, entity)
			basePath += "/o/" + objectPathEscape(object)
		}
		scheme, host := objectAPIBase(r)
		sum := sha256.Sum256([]byte(id + ":" + role))
		etag := base64.StdEncoding.EncodeToString(sum[:])
		entry := map[string]any{
			"kind":     kind,
			"id":       id,
			"selfLink": fmt.Sprintf("%s://%s%s/acl/%s", scheme, host, basePath, url.PathEscape(entity)),
			"bucket":   bucket,
			"entity":   entity,
			"role":     role,
			"etag":     etag,
		}
		if objectLevel && obj != nil {
			entry["object"] = object
			entry["generation"] = fmt.Sprintf("%d", obj.Generation)
			entry["objectGeneration"] = fmt.Sprintf("%d", obj.Generation)
		}
		return entry
	}

	switch r.Method {
	case http.MethodGet:
		if entity == "" {
			entries, err := backend.list()
			if err != nil {
				writeACLError(w, bucket, object, err)
				return
			}
			items := make([]map[string]any, 0, len(entries))
			for _, item := range entries {
				items = append(items, aclEntry(item.Entity, item.Role))
			}
			kind := "storage#bucketAccessControls"
			if objectLevel {
				kind = "storage#objectAccessControls"
			}
			writeJSON(w, http.StatusOK, map[string]any{"kind": kind, "items": items})
			return
		}
		role, found, err := backend.get(entity)
		if err != nil {
			writeACLError(w, bucket, object, err)
			return
		}
		if !found {
			gcperrors.NotFound(w, "ACL entry not found")
			return
		}
		writeJSON(w, http.StatusOK, aclEntry(entity, role))
	case http.MethodPost:
		var body struct {
			Entity string `json:"entity"`
			Role   string `json:"role"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
			gcperrors.InvalidArgument(w, "invalid ACL body")
			return
		}
		newEntity := strings.TrimSpace(body.Entity)
		role := strings.ToUpper(strings.TrimSpace(body.Role))
		if newEntity == "" {
			gcperrors.InvalidArgument(w, "entity is required")
			return
		}
		validRoles := aclRolesBucket
		if objectLevel {
			validRoles = aclRolesObject
		}
		if !aclRoleValid(role, validRoles) {
			gcperrors.InvalidArgument(w, "invalid role")
			return
		}
		if err := backend.insert(newEntity, role); err != nil {
			writeACLError(w, bucket, object, err)
			return
		}
		writeJSON(w, http.StatusOK, aclEntry(newEntity, role))
	case http.MethodPut, http.MethodPatch:
		var body struct {
			Role string `json:"role"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
			gcperrors.InvalidArgument(w, "invalid ACL body")
			return
		}
		validRoles := aclRolesBucket
		if objectLevel {
			validRoles = aclRolesObject
		}
		role := strings.ToUpper(strings.TrimSpace(body.Role))
		if entity == "" || !aclRoleValid(role, validRoles) {
			gcperrors.InvalidArgument(w, "entity and a valid role are required")
			return
		}
		updated, err := backend.set(entity, role)
		if err != nil {
			writeACLError(w, bucket, object, err)
			return
		}
		if !updated {
			gcperrors.NotFound(w, "ACL entry not found")
			return
		}
		writeJSON(w, http.StatusOK, aclEntry(entity, role))
	case http.MethodDelete:
		if entity == "" {
			gcperrors.InvalidArgument(w, "entity is required")
			return
		}
		deleted, err := backend.remove(entity)
		if err != nil {
			writeACLError(w, bucket, object, err)
			return
		}
		if !deleted {
			gcperrors.NotFound(w, "ACL entry not found")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, POST, PUT, PATCH, DELETE")
		gcperrors.WriteREST(w, http.StatusMethodNotAllowed, gcperrors.StatusInvalidArgument, "Method not allowed.")
	}
}

func aclKey(bucket, object string) string {
	return bucket + "\x00" + object
}

func aclRoleValid(role, allowed string) bool {
	for _, candidate := range strings.Split(allowed, ",") {
		if role == candidate {
			return true
		}
	}
	return false
}

func defaultACLEntries(b *store.Bucket, obj *store.ObjectMeta) map[string]map[string]any {
	project := b.ProjectID
	number := store.LabProjectNumber(project)
	entries := map[string]map[string]any{
		"project-owners-" + number:  {"role": "OWNER"},
		"project-editors-" + number: {"role": "OWNER"},
		"project-viewers-" + number: {"role": "READER"},
	}
	return entries
}
