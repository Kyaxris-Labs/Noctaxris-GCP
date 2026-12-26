package firestore

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/gcperrors"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type restPrincipalFunc func(*http.Request) (authn.Principal, bool)

// MountREST registers Firestore REST document create/get/patch on the shared HTTP mux.
// Owner ACL matches gRPC: Identity Toolkit uid may read or write only
// .../databases/(default)/documents/users/{uid}. Named database ids are accepted
// on the data plane and persisted for database list/get.
func (s *Service) MountREST(mux *http.ServeMux, principalFrom restPrincipalFunc) {
	mux.HandleFunc("GET /v1/projects/{project}/databases", s.wrapREST(principalFrom, s.restListDatabases))
	mux.HandleFunc("POST /v1/projects/{project}/databases", s.wrapREST(principalFrom, s.restCreateDatabase))
	mux.HandleFunc("GET /v1/projects/{project}/databases/{database}", s.wrapREST(principalFrom, s.restGetDatabase))
	mux.HandleFunc("POST /v1/projects/{project}/databases/{database}/documents:commit", s.wrapREST(principalFrom, s.restCommit))
	mux.HandleFunc("POST /v1/projects/{project}/databases/{database}/documents:batchGet", s.wrapREST(principalFrom, s.restBatchGet))
	mux.HandleFunc("POST /v1/projects/{project}/databases/{database}/documents:runQuery", s.wrapREST(principalFrom, s.restRunQuery))
	mux.HandleFunc("POST /v1/projects/{project}/databases/{database}/documents:listCollectionIds", s.wrapREST(principalFrom, s.restListCollectionIds))
	mux.HandleFunc("GET /v1/projects/{project}/databases/{database}/documents/{document...}", s.wrapREST(principalFrom, s.restGetDocument))
	mux.HandleFunc("POST /v1/projects/{project}/databases/{database}/documents/{collection}", s.wrapREST(principalFrom, s.restCreateDocument))
	mux.HandleFunc("PATCH /v1/projects/{project}/databases/{database}/documents/{document...}", s.wrapREST(principalFrom, s.restPatchDocument))
}

func (s *Service) wrapREST(principalFrom restPrincipalFunc, h func(http.ResponseWriter, *http.Request, authn.Principal)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := principalFrom(r)
		if !ok {
			gcperrors.Unauthenticated(w, "")
			return
		}
		h(w, r, p)
	}
}

func (s *Service) restCreateDocument(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	database := r.PathValue("database")
	collection := r.PathValue("collection")
	if err := validateDatabaseID(database); err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	if collection == "" || strings.Contains(collection, "/") {
		gcperrors.InvalidArgument(w, "collection is required")
		return
	}
	docID := r.URL.Query().Get("documentId")
	if docID == "" {
		docID = newDocID()
	}
	path := fmt.Sprintf("projects/%s/databases/%s/documents/%s/%s", project, database, collection, docID)
	if err := s.authorizeWritePrincipal(p, "datastore.entities.create", project, path); err != nil {
		writeFirestoreRESTErr(w, err)
		return
	}
	fieldsJSON, err := restFieldsJSON(r)
	if err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	if _, ok, err := s.Store.GetFirestoreDoc(path); err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	} else if ok {
		gcperrors.WriteREST(w, http.StatusConflict, gcperrors.StatusAlreadyExists, "Document already exists: "+path)
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	d := store.FirestoreDoc{
		Path: path, ProjectID: project, CollectionID: collection, DocumentID: docID,
		FieldsJSON: fieldsJSON, CreateTime: now, UpdateTime: now,
	}
	if err := s.Store.PutFirestoreDoc(d); err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if err := s.ensureFirestoreDatabase(project, database); err != nil {
		writeFirestoreRESTErr(w, err)
		return
	}
	writeJSONREST(w, http.StatusOK, restDocument(d))
}

func (s *Service) restGetDocument(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	database := r.PathValue("database")
	docPath := strings.Trim(r.PathValue("document"), "/")
	if err := validateDatabaseID(database); err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	if docPath == "" {
		gcperrors.InvalidArgument(w, "document path is required")
		return
	}
	segments := strings.Split(docPath, "/")
	if len(segments)%2 == 1 {
		s.restListDocuments(w, r, p, project, database, docPath)
		return
	}
	if !strings.Contains(docPath, "/") {
		gcperrors.InvalidArgument(w, "document path is required")
		return
	}
	path := fmt.Sprintf("projects/%s/databases/%s/documents/%s", project, database, docPath)
	if err := s.authorizeReadPrincipal(p, project, path); err != nil {
		writeFirestoreRESTErr(w, err)
		return
	}
	d, ok, err := s.Store.GetFirestoreDoc(path)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Document '"+path+"' not found")
		return
	}
	writeJSONREST(w, http.StatusOK, restDocument(d))
}

func (s *Service) restPatchDocument(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	database := r.PathValue("database")
	docPath := strings.Trim(r.PathValue("document"), "/")
	if err := validateDatabaseID(database); err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	if docPath == "" || !strings.Contains(docPath, "/") {
		gcperrors.InvalidArgument(w, "document path is required")
		return
	}
	path := fmt.Sprintf("projects/%s/databases/%s/documents/%s", project, database, docPath)
	if err := s.authorizeWritePrincipal(p, "datastore.entities.update", project, path); err != nil {
		writeFirestoreRESTErr(w, err)
		return
	}
	fieldsJSON, err := restFieldsJSON(r)
	if err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	existing, ok, err := s.Store.GetFirestoreDoc(path)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, coll, docID, err := parseDocPath(path)
	if err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	d := store.FirestoreDoc{
		Path: path, ProjectID: project, CollectionID: coll, DocumentID: docID,
		FieldsJSON: fieldsJSON, CreateTime: now, UpdateTime: now,
	}
	if ok {
		d.CreateTime = existing.CreateTime
	}
	if err := s.Store.PutFirestoreDoc(d); err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if err := s.ensureFirestoreDatabase(project, database); err != nil {
		writeFirestoreRESTErr(w, err)
		return
	}
	writeJSONREST(w, http.StatusOK, restDocument(d))
}

func restFieldsJSON(r *http.Request) (string, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("unable to read body")
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return "{}", nil
	}
	var wrap struct {
		Fields json.RawMessage `json:"fields"`
	}
	if err := json.Unmarshal(body, &wrap); err != nil {
		return "", fmt.Errorf("invalid JSON body")
	}
	if len(wrap.Fields) == 0 {
		return "{}", nil
	}
	return string(wrap.Fields), nil
}

func restDocument(d store.FirestoreDoc) map[string]any {
	var fields any = map[string]any{}
	if d.FieldsJSON != "" && d.FieldsJSON != "{}" {
		_ = json.Unmarshal([]byte(d.FieldsJSON), &fields)
	}
	return map[string]any{
		"name":       d.Path,
		"fields":     fields,
		"createTime": d.CreateTime,
		"updateTime": d.UpdateTime,
	}
}

func writeJSONREST(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeFirestoreRESTErr(w http.ResponseWriter, err error) {
	st, ok := status.FromError(err)
	if !ok {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	switch st.Code() {
	case codes.PermissionDenied:
		gcperrors.PermissionDenied(w, st.Message())
	case codes.Unauthenticated:
		gcperrors.Unauthenticated(w, st.Message())
	case codes.NotFound:
		gcperrors.NotFound(w, st.Message())
	case codes.AlreadyExists:
		gcperrors.WriteREST(w, http.StatusConflict, gcperrors.StatusAlreadyExists, st.Message())
	case codes.InvalidArgument:
		gcperrors.InvalidArgument(w, st.Message())
	case codes.FailedPrecondition:
		gcperrors.WriteREST(w, http.StatusBadRequest, gcperrors.StatusFailedPrecondition, st.Message())
	case codes.OutOfRange:
		gcperrors.WriteREST(w, http.StatusBadRequest, gcperrors.StatusOutOfRange, st.Message())
	case codes.Aborted:
		gcperrors.WriteREST(w, http.StatusConflict, gcperrors.StatusAborted, st.Message())
	case codes.ResourceExhausted:
		gcperrors.WriteREST(w, http.StatusTooManyRequests, gcperrors.StatusResourceExhausted, st.Message())
	case codes.Unimplemented:
		gcperrors.WriteREST(w, http.StatusNotImplemented, gcperrors.StatusUnimplemented, st.Message())
	case codes.Unavailable:
		gcperrors.WriteREST(w, http.StatusServiceUnavailable, gcperrors.StatusUnavailable, st.Message())
	case codes.DeadlineExceeded:
		gcperrors.WriteREST(w, http.StatusGatewayTimeout, gcperrors.StatusDeadlineExceeded, st.Message())
	default:
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, st.Message())
	}
}
