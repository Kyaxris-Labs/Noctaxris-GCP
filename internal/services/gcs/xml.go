package gcs

import (
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/gcperrors"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
)

func xmlVersionsRequested(q url.Values) bool {
	if q == nil {
		return false
	}
	if _, ok := q["versions"]; !ok {
		return false
	}
	v := strings.TrimSpace(q.Get("versions"))
	if v == "" {
		return true
	}
	return strings.EqualFold(v, "true") || strings.EqualFold(v, "yes") || v == "1"
}

func (h *Handler) requireXMLHMAC(w http.ResponseWriter, r *http.Request) (authn.Principal, bool) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(strings.TrimSpace(auth), store.LabGCSSignAlgo) {
		gcperrors.Unauthenticated(w, "GOOG4-HMAC-SHA256 Authorization required")
		return authn.Principal{}, false
	}
	accessID := store.GOOG4AccessID(auth)
	secret, ok, err := h.Store.HMACSecret(accessID)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return authn.Principal{}, false
	}
	if !ok {
		gcperrors.Unauthenticated(w, "unknown HMAC access id")
		return authn.Principal{}, false
	}
	host := goog4HMACVerifyHost(r.Host)
	googDate := r.Header.Get("x-goog-date")
	if googDate == "" {
		googDate = r.Header.Get("X-Goog-Date")
	}
	paths := goog4HMACVerifyPaths(r.Host, r.URL.Path)
	var verifyErr error
	for _, path := range paths {
		verifyErr = store.VerifyGOOG4HMACHeader(r.Method, host, path, auth, googDate, secret, time.Time{}, r.URL.Query())
		if verifyErr == nil {
			return authn.Principal{Email: "hmac:" + accessID, IsRoot: false}, true
		}
	}
	if verifyErr == nil {
		verifyErr = fmt.Errorf("signature mismatch")
	}
	gcperrors.Unauthenticated(w, "invalid HMAC signature: "+verifyErr.Error())
	return authn.Principal{}, false
}

// goog4HMACVerifyHost is the Host value used in the GOOG4 canonical request.
// Clients sign the request Host; strip :443 (HTTPS default) so Host matches.
func goog4HMACVerifyHost(host string) string {
	if host == "" {
		return "127.0.0.1:4588"
	}
	lower := strings.ToLower(host)
	if h, port, ok := strings.Cut(lower, ":"); ok && port == "443" {
		return h
	}
	return host
}

// goog4HMACVerifyPaths returns candidate canonical paths for GOOG4 verify.
// When Host is storage.googleapis.com, rewriteLabHostPath prefixes /storage/xml
// onto the wire path clients signed; try the wire path first, then the rewritten path.
func goog4HMACVerifyPaths(host, path string) []string {
	hostKey := strings.ToLower(strings.TrimSpace(host))
	if i := strings.IndexByte(hostKey, ':'); i >= 0 {
		hostKey = hostKey[:i]
	}
	if hostKey == "storage.googleapis.com" && strings.HasPrefix(path, "/storage/xml") {
		wire := strings.TrimPrefix(path, "/storage/xml")
		if wire == "" {
			wire = "/"
		}
		if wire != path {
			return []string{wire, path}
		}
	}
	return []string{path}
}

// authorizeHMACStorage evaluates JSON-equivalent storage IAM as the HMAC key's
// service account (never Handler.Principal, never root). Fail closed.
func (h *Handler) authorizeHMACStorage(w http.ResponseWriter, hmacPrincipal authn.Principal, permission, bucketName string) bool {
	accessID, ok := strings.CutPrefix(hmacPrincipal.Email, "hmac:")
	if !ok || strings.TrimSpace(accessID) == "" {
		gcperrors.PermissionDenied(w, "")
		return false
	}
	k, found, err := h.Store.GetHMACKey(accessID)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return false
	}
	if !found {
		gcperrors.PermissionDenied(w, "")
		return false
	}
	email := strings.TrimSpace(k.ServiceAccountEmail)
	if email == "" {
		gcperrors.PermissionDenied(w, "")
		return false
	}
	b, ok, err := h.Store.GetBucket(bucketName)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return false
	}
	if !ok {
		gcperrors.NotFound(w, "bucket not found")
		return false
	}
	var resources []string
	if b.Name != "" {
		resources = append(resources, store.BucketIAMResource(b.Name))
	}
	if b.ProjectID != "" {
		resources = append(resources, projectResource(b.ProjectID))
	}
	allowed, err := h.Authz.EvaluateAny(email, false, permission, resources...)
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

func (h *Handler) xmlListBucket(w http.ResponseWriter, r *http.Request) {
	hmacP, ok := h.requireXMLHMAC(w, r)
	if !ok {
		return
	}
	bucket := r.PathValue("bucket")
	if !h.authorizeHMACStorage(w, hmacP, "storage.objects.list", bucket) {
		return
	}
	if _, ok, err := h.Store.GetBucket(bucket); err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	} else if !ok {
		gcperrors.NotFound(w, "bucket not found")
		return
	}
	prefix := r.URL.Query().Get("prefix")
	versions := xmlVersionsRequested(r.URL.Query())
	var items []store.ObjectMeta
	var err error
	if versions {
		items, err = h.Store.ListObjectGenerations(bucket, prefix)
	} else {
		items, err = h.Store.ListObjects(bucket, prefix)
	}
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	type content struct {
		XMLName    xml.Name `xml:"Contents"`
		Key        string   `xml:"Key"`
		Size       int64    `xml:"Size"`
		Generation int64    `xml:"Generation"`
	}
	type listResult struct {
		XMLName  xml.Name  `xml:"ListBucketResult"`
		Xmlns    string    `xml:"xmlns,attr"`
		Name     string    `xml:"Name"`
		Prefix   string    `xml:"Prefix"`
		Contents []content `xml:"Contents"`
	}
	out := listResult{Xmlns: "http://doc.s3.amazonaws.com/2006-03-01", Name: bucket, Prefix: prefix}
	for _, o := range items {
		out.Contents = append(out.Contents, content{Key: o.Name, Size: o.Size, Generation: o.Generation})
	}
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	enc := xml.NewEncoder(w)
	_ = enc.Encode(out)
}

func (h *Handler) xmlGetObject(w http.ResponseWriter, r *http.Request) {
	hmacP, ok := h.requireXMLHMAC(w, r)
	if !ok {
		return
	}
	bucket := r.PathValue("bucket")
	if !h.authorizeHMACStorage(w, hmacP, "storage.objects.get", bucket) {
		return
	}
	object := r.PathValue("object")
	var gen int64
	if g := r.URL.Query().Get("generation"); g != "" {
		n, err := strconv.ParseInt(g, 10, 64)
		if err != nil {
			gcperrors.InvalidArgument(w, "invalid generation")
			return
		}
		gen = n
	}
	obj, ok, err := h.Store.GetObject(bucket, object, gen)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "object not found")
		return
	}
	data, err := h.Store.ReadObjectBytes(obj)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	w.Header().Set("Content-Type", obj.ContentType)
	w.Header().Set("x-goog-generation", strconv.FormatInt(obj.Generation, 10))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (h *Handler) xmlPutObject(w http.ResponseWriter, r *http.Request) {
	hmacP, ok := h.requireXMLHMAC(w, r)
	if !ok {
		return
	}
	bucket := r.PathValue("bucket")
	if !h.authorizeHMACStorage(w, hmacP, "storage.objects.create", bucket) {
		return
	}
	object := r.PathValue("object")
	body, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		gcperrors.InvalidArgument(w, "read body")
		return
	}
	ct := r.Header.Get("Content-Type")
	obj, err := h.Store.PutObjectBytes(bucket, object, ct, body)
	if err != nil {
		if strings.Contains(err.Error(), "bucket not found") {
			gcperrors.NotFound(w, "bucket not found")
			return
		}
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	w.Header().Set("x-goog-generation", strconv.FormatInt(obj.Generation, 10))
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) createHMACKey(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	sa := r.URL.Query().Get("serviceAccountEmail")
	if _, ok := h.requireStorage(w, r, "storage.hmacKeys.create", "", project); !ok {
		return
	}
	if sa == "" {
		gcperrors.InvalidArgument(w, "serviceAccountEmail is required")
		return
	}
	k, err := h.Store.CreateHMACKey(project, sa)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"kind":     "storage#hmacKey",
		"metadata": hmacMeta(k, false),
		"secret":   k.Secret,
	})
}

func (h *Handler) listHMACKeys(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	if _, ok := h.requireStorage(w, r, "storage.hmacKeys.list", "", project); !ok {
		return
	}
	list, err := h.Store.ListHMACKeys(project)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	items := make([]map[string]any, 0, len(list))
	for i := range list {
		items = append(items, hmacMeta(&list[i], true))
	}
	writeJSON(w, http.StatusOK, map[string]any{"kind": "storage#hmacKeysMetadata", "items": items})
}

func (h *Handler) getHMACKey(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	if _, ok := h.requireStorage(w, r, "storage.hmacKeys.get", "", project); !ok {
		return
	}
	k, found, err := h.Store.GetHMACKey(r.PathValue("accessId"))
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !found || !hmacKeyOwnedByProject(k, project) {
		gcperrors.NotFound(w, "hmac key not found")
		return
	}
	writeJSON(w, http.StatusOK, hmacMeta(k, true))
}

func (h *Handler) deleteHMACKey(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	if _, ok := h.requireStorage(w, r, "storage.hmacKeys.delete", "", project); !ok {
		return
	}
	accessID := r.PathValue("accessId")
	k, found, err := h.Store.GetHMACKey(accessID)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !found || !hmacKeyOwnedByProject(k, project) {
		gcperrors.NotFound(w, "hmac key not found")
		return
	}
	deleted, err := h.Store.DeleteHMACKey(accessID)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !deleted {
		gcperrors.NotFound(w, "hmac key not found")
		return
	}
	w.WriteHeader(http.StatusOK)
}

// hmacKeyOwnedByProject is true when the stored project is non-empty and equals the URL project.
func hmacKeyOwnedByProject(k *store.HMACKey, project string) bool {
	return k != nil && k.ProjectID != "" && k.ProjectID == project
}

func hmacMeta(k *store.HMACKey, hideSecret bool) map[string]any {
	m := map[string]any{
		"kind":                "storage#hmacKeyMetadata",
		"id":                  k.AccessID,
		"selfLink":            fmt.Sprintf("/storage/v1/projects/%s/hmacKeys/%s", k.ProjectID, k.AccessID),
		"accessId":            k.AccessID,
		"projectId":           k.ProjectID,
		"serviceAccountEmail": k.ServiceAccountEmail,
		"state":               k.State,
		"timeCreated":         store.FormatGCSDateTime(k.CreatedAt),
	}
	if !hideSecret && k.Secret != "" {
		m["secret"] = k.Secret
	}
	return m
}
