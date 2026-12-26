package firestore

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/gcperrors"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/restlab"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (s *Service) restRequireProject(p authn.Principal, permission, project string) error {
	ok, err := s.Authz.Evaluate(p.Email, p.IsRoot, permission, "projects/"+project)
	if err != nil {
		return status.Errorf(codes.Internal, "authz: %v", err)
	}
	if !ok {
		return status.Error(codes.PermissionDenied, "The caller does not have permission.")
	}
	return nil
}

func firestoreDatabaseJSON(project, database string) map[string]any {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	name := databaseResourceName(project, database)
	return map[string]any{
		"name":                          name,
		"uid":                           stableDatabaseUID(project, database),
		"createTime":                    now,
		"updateTime":                    now,
		"locationId":                    "nam5",
		"type":                          "FIRESTORE_NATIVE",
		"concurrencyMode":               "OPTIMISTIC",
		"appEngineIntegrationMode":      "DISABLED",
		"pointInTimeRecoveryEnablement": "POINT_IN_TIME_RECOVERY_DISABLED",
		"etag":                          "ACAB",
	}
}

func firestoreDatabaseJSONFromStore(db store.FirestoreDatabase) map[string]any {
	return map[string]any{
		"name":                          db.Name,
		"uid":                           db.UID,
		"createTime":                    db.CreateTime,
		"updateTime":                    db.UpdateTime,
		"locationId":                    db.LocationID,
		"type":                          db.Type,
		"concurrencyMode":               db.ConcurrencyMode,
		"appEngineIntegrationMode":      db.AppEngineIntegrationMode,
		"pointInTimeRecoveryEnablement": db.PointInTimeRecoveryEnablement,
		"etag":                          db.Etag,
	}
}

func stableDatabaseUID(project, database string) string {
	return databaseResourceName(project, database)
}

func (s *Service) restListDatabases(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	if err := s.restRequireProject(p, "datastore.databases.list", project); err != nil {
		writeFirestoreRESTErr(w, err)
		return
	}
	databases := []map[string]any{firestoreDatabaseJSON(project, defaultDatabaseID)}
	rows, err := s.Store.ListFirestoreDatabases(project)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	for _, db := range rows {
		if db.DatabaseID == "" || db.DatabaseID == defaultDatabaseID {
			continue
		}
		databases = append(databases, firestoreDatabaseJSONFromStore(db))
	}
	writeJSONREST(w, http.StatusOK, map[string]any{"databases": databases})
}

func (s *Service) restCreateDatabase(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	databaseID := strings.TrimSpace(r.URL.Query().Get("databaseId"))
	if err := validateDatabaseID(databaseID); err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	if err := s.restRequireProject(p, "datastore.databases.create", project); err != nil {
		writeFirestoreRESTErr(w, err)
		return
	}
	if databaseID == defaultDatabaseID {
		gcperrors.WriteREST(w, http.StatusConflict, gcperrors.StatusAlreadyExists, "Database already exists: "+defaultDatabaseID)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		gcperrors.InvalidArgument(w, "unable to read body")
		return
	}
	var req struct {
		LocationID string `json:"locationId"`
		Type       string `json:"type"`
	}
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			gcperrors.InvalidArgument(w, "invalid database body")
			return
		}
	}
	if req.Type != "" && req.Type != "FIRESTORE_NATIVE" {
		gcperrors.InvalidArgument(w, "only FIRESTORE_NATIVE databases are supported")
		return
	}
	db, created, err := s.Store.CreateFirestoreDatabase(project, databaseID, req.LocationID)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !created {
		gcperrors.WriteREST(w, http.StatusConflict, gcperrors.StatusAlreadyExists, "Database already exists: "+databaseID)
		return
	}
	writeJSONREST(w, http.StatusOK, map[string]any{
		"name":     fmt.Sprintf("projects/%s/databases/%s/operations/create-%s", project, databaseID, databaseID),
		"done":     true,
		"response": firestoreDatabaseJSONFromStore(db),
	})
}

func (s *Service) restGetDatabase(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	database := r.PathValue("database")
	if err := validateDatabaseID(database); err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	if err := s.restRequireProject(p, "datastore.databases.get", project); err != nil {
		writeFirestoreRESTErr(w, err)
		return
	}
	if database == defaultDatabaseID {
		writeJSONREST(w, http.StatusOK, firestoreDatabaseJSON(project, database))
		return
	}
	db, ok, err := s.Store.GetFirestoreDatabase(project, database)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	if !ok {
		gcperrors.NotFound(w, "Database not found: "+database)
		return
	}
	writeJSONREST(w, http.StatusOK, firestoreDatabaseJSONFromStore(db))
}

func (s *Service) restListDocuments(w http.ResponseWriter, r *http.Request, p authn.Principal, project, database, collectionPath string) {
	segments := strings.Split(strings.Trim(collectionPath, "/"), "/")
	collectionID := segments[len(segments)-1]
	parentPath := strings.Join(segments[:len(segments)-1], "/")
	base := fmt.Sprintf("projects/%s/databases/%s/documents", project, database)
	if err := s.authorizeOwnerOrIAM(p, "datastore.entities.list", project, base+"/"+collectionPath+"/_"); err != nil {
		writeFirestoreRESTErr(w, err)
		return
	}
	offset, limit, perr := restlab.ParsePageParams(r, 100, 1000)
	if perr != nil {
		gcperrors.InvalidArgument(w, perr.Error())
		return
	}
	parentDocuments := base
	if parentPath != "" {
		parentDocuments = base + "/" + parentPath
	}
	docs, err := s.Store.ListFirestoreDocs(project, parentDocuments, collectionID, offset+limit)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	items := make([]map[string]any, 0, len(docs))
	for _, d := range docs {
		items = append(items, restDocument(d))
	}
	page, next := restlab.PageSlice(items, offset, limit)
	out := map[string]any{"documents": page}
	if next != "" {
		out["nextPageToken"] = next
	}
	writeJSONREST(w, http.StatusOK, out)
}

type restWrite struct {
	Update     json.RawMessage `json:"update"`
	Delete     string          `json:"delete"`
	Transform  json.RawMessage `json:"transform"`
	UpdateMask json.RawMessage `json:"updateMask"`
}

func (s *Service) restCommit(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	database := r.PathValue("database")
	if err := validateDatabaseID(database); err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		gcperrors.InvalidArgument(w, "unable to read body")
		return
	}
	var req struct {
		Writes []restWrite `json:"writes"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		gcperrors.InvalidArgument(w, "invalid commit body")
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	results := make([]map[string]any, 0, len(req.Writes))
	touched := false
	for _, write := range req.Writes {
		if strings.TrimSpace(write.Delete) != "" {
			path := strings.TrimPrefix(strings.TrimSpace(write.Delete), "/")
			if err := s.authorizeWritePrincipal(p, "datastore.entities.delete", project, path); err != nil {
				writeFirestoreRESTErr(w, err)
				return
			}
			if err := requireDocInProjectDatabase(path, project, database); err != nil {
				gcperrors.InvalidArgument(w, err.Error())
				return
			}
			if _, err := s.Store.DeleteFirestoreDoc(path); err != nil {
				gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
				return
			}
			touched = true
			results = append(results, map[string]any{"updateTime": now})
			continue
		}
		if len(write.Transform) > 0 || len(write.Update) == 0 {
			results = append(results, map[string]any{"updateTime": now})
			continue
		}
		var update struct {
			Name   string          `json:"name"`
			Fields json.RawMessage `json:"fields"`
		}
		if err := json.Unmarshal(write.Update, &update); err != nil || strings.TrimSpace(update.Name) == "" {
			gcperrors.InvalidArgument(w, "write.update requires a document name")
			return
		}
		path := strings.TrimPrefix(strings.TrimSpace(update.Name), "/")
		if err := s.authorizeWritePrincipal(p, "datastore.entities.update", project, path); err != nil {
			writeFirestoreRESTErr(w, err)
			return
		}
		if err := requireDocInProjectDatabase(path, project, database); err != nil {
			gcperrors.InvalidArgument(w, err.Error())
			return
		}
		docID, collectionID := docPartsForREST(path)
		if docID == "" || collectionID == "" {
			gcperrors.InvalidArgument(w, "invalid document name")
			return
		}
		fieldsJSON := "{}"
		if len(update.Fields) > 0 {
			fieldsJSON = string(update.Fields)
		}
		existing, ok, err := s.Store.GetFirestoreDoc(path)
		if err != nil {
			gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
			return
		}
		createTime := now
		if ok {
			createTime = existing.CreateTime
		}
		if err := s.Store.PutFirestoreDoc(store.FirestoreDoc{
			Path: path, ProjectID: project, CollectionID: collectionID, DocumentID: docID,
			FieldsJSON: fieldsJSON, CreateTime: createTime, UpdateTime: now,
		}); err != nil {
			gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
			return
		}
		touched = true
		results = append(results, map[string]any{"updateTime": now})
	}
	if touched {
		if err := s.ensureFirestoreDatabase(project, database); err != nil {
			writeFirestoreRESTErr(w, err)
			return
		}
	}
	writeJSONREST(w, http.StatusOK, map[string]any{"writeResults": results, "commitTime": now})
}

func docPartsForREST(path string) (docID, collectionID string) {
	const marker = "/documents/"
	idx := strings.Index(path, marker)
	if idx < 0 {
		return "", ""
	}
	rest := strings.Trim(path[idx+len(marker):], "/")
	parts := strings.Split(rest, "/")
	if len(parts) < 2 || len(parts)%2 != 0 {
		return "", ""
	}
	return parts[len(parts)-1], parts[len(parts)-2]
}

func (s *Service) restBatchGet(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	database := r.PathValue("database")
	if err := validateDatabaseID(database); err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	var req struct {
		Documents []string `json:"documents"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		gcperrors.InvalidArgument(w, "invalid batchGet body")
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	out := make([]map[string]any, 0, len(req.Documents))
	for _, name := range req.Documents {
		path := strings.TrimPrefix(strings.TrimSpace(name), "/")
		if err := s.authorizeReadPrincipal(p, project, path); err != nil {
			writeFirestoreRESTErr(w, err)
			return
		}
		if err := requireDocInProjectDatabase(path, project, database); err != nil {
			gcperrors.InvalidArgument(w, err.Error())
			return
		}
		d, ok, err := s.Store.GetFirestoreDoc(path)
		if err != nil {
			gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
			return
		}
		if !ok {
			out = append(out, map[string]any{"missing": path, "readTime": now})
			continue
		}
		out = append(out, map[string]any{"found": restDocument(d), "readTime": now})
	}
	writeJSONREST(w, http.StatusOK, out)
}

func (s *Service) restRunQuery(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	database := r.PathValue("database")
	if err := validateDatabaseID(database); err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	var req struct {
		StructuredQuery struct {
			From []struct {
				CollectionID string `json:"collectionId"`
			} `json:"from"`
			Limit *int `json:"limit"`
		} `json:"structuredQuery"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || json.Unmarshal(body, &req) != nil {
		gcperrors.InvalidArgument(w, "invalid runQuery body")
		return
	}
	if len(req.StructuredQuery.From) == 0 || strings.TrimSpace(req.StructuredQuery.From[0].CollectionID) == "" {
		gcperrors.InvalidArgument(w, "structuredQuery.from.collectionId is required")
		return
	}
	if err := s.restRequireProject(p, "datastore.entities.list", project); err != nil {
		writeFirestoreRESTErr(w, err)
		return
	}
	collectionID := strings.TrimSpace(req.StructuredQuery.From[0].CollectionID)
	limit := 1000
	if req.StructuredQuery.Limit != nil && *req.StructuredQuery.Limit > 0 {
		limit = *req.StructuredQuery.Limit
	}
	docs, err := s.Store.ListFirestoreDocsByCollectionInDatabase(project, database, collectionID, limit)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	out := make([]map[string]any, 0, len(docs))
	for _, d := range docs {
		out = append(out, map[string]any{"document": restDocument(d), "readTime": now})
	}
	writeJSONREST(w, http.StatusOK, out)
}

func (s *Service) restListCollectionIds(w http.ResponseWriter, r *http.Request, p authn.Principal) {
	project := r.PathValue("project")
	database := r.PathValue("database")
	if err := validateDatabaseID(database); err != nil {
		gcperrors.InvalidArgument(w, err.Error())
		return
	}
	if err := s.restRequireProject(p, "datastore.entities.list", project); err != nil {
		writeFirestoreRESTErr(w, err)
		return
	}
	ids, err := s.Store.ListFirestoreCollectionIDsInDatabase(project, database)
	if err != nil {
		gcperrors.WriteREST(w, http.StatusInternalServerError, gcperrors.StatusInternal, err.Error())
		return
	}
	sort.Strings(ids)
	offset, limit, perr := restlab.ParsePageParams(r, 100, 1000)
	if perr != nil {
		gcperrors.InvalidArgument(w, perr.Error())
		return
	}
	page, next := restlab.PageSlice(ids, offset, limit)
	out := map[string]any{"collectionIds": page}
	if next != "" {
		out["nextPageToken"] = next
	}
	writeJSONREST(w, http.StatusOK, out)
}
