package firestore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"cloud.google.com/go/firestore/apiv1/firestorepb"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/gcperrors"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/restlab"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/store"
	"github.com/google/uuid"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Service implements google.firestore.v1.Firestore for lab depth.
type Service struct {
	firestorepb.UnimplementedFirestoreServer
	Store *store.Store
	Authn *authn.Authenticator
	Authz *authz.Evaluator
	// PrincipalFrom returns a principal already attached to ctx (e.g. by a gRPC interceptor).
	PrincipalFrom func(context.Context) (authn.Principal, bool)
}

func (s *Service) principal(ctx context.Context) (authn.Principal, error) {
	if s.PrincipalFrom != nil {
		if p, ok := s.PrincipalFrom(ctx); ok {
			return p, nil
		}
	}
	if s.Authn == nil {
		return authn.Principal{}, status.Error(codes.Unauthenticated, "authenticator not configured")
	}
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return authn.Principal{}, status.Error(codes.Unauthenticated, "missing metadata")
	}
	vals := md.Get("authorization")
	if len(vals) == 0 {
		return authn.Principal{}, status.Error(codes.Unauthenticated, "missing authorization")
	}
	raw := vals[0]
	const prefix = "Bearer "
	if !strings.HasPrefix(raw, prefix) {
		return authn.Principal{}, status.Error(codes.Unauthenticated, "expected Bearer token")
	}
	token := strings.TrimSpace(strings.TrimPrefix(raw, prefix))
	p, err := s.Authn.AuthenticateToken(token)
	if err == nil {
		return p, nil
	}
	if uid, ok := authn.LabIdentityToolkitUID(token); ok {
		return authn.Principal{Email: "user:" + uid, IsRoot: false}, nil
	}
	if err == authn.ErrUnauthenticated {
		return authn.Principal{}, status.Error(codes.Unauthenticated, "unauthenticated")
	}
	return authn.Principal{}, err
}

func (s *Service) require(ctx context.Context, permission, projectID string) (authn.Principal, error) {
	return s.requirePermissions(ctx, projectID, permission)
}

// requirePermissions authenticates, gates Service Usage, then Evaluate each permission (fail-closed).
func (s *Service) requirePermissions(ctx context.Context, projectID string, permissions ...string) (authn.Principal, error) {
	p, err := s.principal(ctx)
	if err != nil {
		if err == authn.ErrUnauthenticated {
			return authn.Principal{}, status.Error(codes.Unauthenticated, "unauthenticated")
		}
		if st, ok := status.FromError(err); ok {
			return authn.Principal{}, st.Err()
		}
		return authn.Principal{}, status.Error(codes.Unauthenticated, err.Error())
	}
	if err := restlab.CheckProjectAPIGates(s.Store, p, projectID, "firestore.googleapis.com"); err != nil {
		if errors.Is(err, store.ErrServiceDisabled) {
			return authn.Principal{}, status.Error(codes.FailedPrecondition, restlab.ServiceDisabledMessage("firestore.googleapis.com"))
		}
		if errors.Is(err, store.ErrVPCSCPerimeter) {
			return authn.Principal{}, status.Error(codes.PermissionDenied, err.Error())
		}
		return authn.Principal{}, status.Errorf(codes.Internal, "%v", err)
	}
	resource := "projects/" + projectID
	for _, permission := range permissions {
		if permission == "" {
			continue
		}
		ok, err := s.Authz.Evaluate(p.Email, p.IsRoot, permission, resource)
		if err != nil {
			return authn.Principal{}, status.Errorf(codes.Internal, "authz: %v", err)
		}
		if !ok {
			return authn.Principal{}, status.Error(codes.PermissionDenied, "The caller does not have permission.")
		}
	}
	return p, nil
}

// permissionsForWrite maps a Firestore Write to IAM entity permissions (GCP Commit/BatchWrite table).
func permissionsForWrite(w *firestorepb.Write) []string {
	if w == nil {
		return nil
	}
	switch w.GetOperation().(type) {
	case *firestorepb.Write_Delete:
		return []string{"datastore.entities.delete"}
	case *firestorepb.Write_Update, *firestorepb.Write_Transform:
		if pre := w.GetCurrentDocument(); pre != nil {
			if c, ok := pre.GetConditionType().(*firestorepb.Precondition_Exists); ok {
				if c.Exists {
					return []string{"datastore.entities.update"}
				}
				return []string{"datastore.entities.create"}
			}
		}
		return []string{"datastore.entities.create", "datastore.entities.update"}
	default:
		return nil
	}
}

func permissionsForWrites(writes []*firestorepb.Write) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, w := range writes {
		for _, p := range permissionsForWrite(w) {
			if _, ok := seen[p]; ok {
				continue
			}
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		// Empty Commit (transaction only): gate on databases.get.
		return []string{"datastore.databases.get"}
	}
	return out
}

func isIdentityToolkitUser(p authn.Principal) bool {
	if p.IsRoot || p.Email == "" {
		return false
	}
	if strings.HasPrefix(p.Email, "user:") {
		return true
	}
	return !strings.Contains(p.Email, "@")
}

func toolkitUID(p authn.Principal) string {
	if strings.HasPrefix(p.Email, "user:") {
		return strings.TrimPrefix(p.Email, "user:")
	}
	return p.Email
}

// ownUsersDoc allows only documents whose path under /documents/ is exactly users/{uid}.
// Suffix containment is rejected so nested collectionIds/documentIds cannot bypass.
func ownUsersDoc(path, uid string) bool {
	return ownUsersDocInProject(path, uid, "")
}

func ownUsersDocInProject(path, uid, projectID string) bool {
	uid = strings.TrimSpace(uid)
	if uid == "" || strings.Contains(uid, "/") {
		return false
	}
	p, databaseID, _, _, err := parseDocumentName(path)
	if err != nil || databaseID != defaultDatabaseID {
		return false
	}
	if projectID != "" && p != projectID {
		return false
	}
	idx := strings.Index(path, "/documents/")
	if idx < 0 {
		return false
	}
	rel := path[idx+len("/documents/"):]
	return rel == "users/"+uid
}

func (s *Service) authorizeWritePrincipal(p authn.Principal, permission, projectID, path string) error {
	return s.authorizeOwnerOrIAM(p, permission, projectID, path)
}

// authorizeReadPrincipal lets Identity Toolkit users read only users/{uid};
// everyone else needs datastore.entities.get on the project.
func (s *Service) authorizeReadPrincipal(p authn.Principal, projectID, path string) error {
	return s.authorizeOwnerOrIAM(p, "datastore.entities.get", projectID, path)
}

func (s *Service) authorizeOwnerOrIAM(p authn.Principal, permission, projectID, path string) error {
	if isIdentityToolkitUser(p) {
		if !ownUsersDocInProject(path, toolkitUID(p), projectID) {
			return status.Error(codes.PermissionDenied, "The caller does not have permission.")
		}
		return nil
	}
	resource := "projects/" + projectID
	ok, err := s.Authz.Evaluate(p.Email, p.IsRoot, permission, resource)
	if err != nil {
		return status.Errorf(codes.Internal, "authz: %v", err)
	}
	if !ok {
		return status.Error(codes.PermissionDenied, "The caller does not have permission.")
	}
	return nil
}

func (s *Service) authorizeWrite(ctx context.Context, permission, projectID, path string) error {
	return s.authorizeCtx(ctx, func(p authn.Principal) error {
		return s.authorizeWritePrincipal(p, permission, projectID, path)
	})
}

func (s *Service) authorizeRead(ctx context.Context, projectID, path string) error {
	return s.authorizeCtx(ctx, func(p authn.Principal) error {
		return s.authorizeReadPrincipal(p, projectID, path)
	})
}

func (s *Service) authorizeCtx(ctx context.Context, check func(authn.Principal) error) error {
	p, err := s.principal(ctx)
	if err != nil {
		if err == authn.ErrUnauthenticated {
			return status.Error(codes.Unauthenticated, "unauthenticated")
		}
		if st, ok := status.FromError(err); ok {
			return st.Err()
		}
		return status.Error(codes.Unauthenticated, err.Error())
	}
	return check(p)
}

const (
	defaultDatabaseID   = "(default)"
	maxDatabaseIDLength = 63
)

// validateDatabaseID accepts (default) or a bounded identifier using letters, digits, hyphen, or underscore.
func validateDatabaseID(databaseID string) error {
	if databaseID == defaultDatabaseID {
		return nil
	}
	if databaseID == "" {
		return fmt.Errorf("database id is required")
	}
	if len(databaseID) > maxDatabaseIDLength {
		return fmt.Errorf("invalid database id %q: exceeds %d characters", databaseID, maxDatabaseIDLength)
	}
	for i := 0; i < len(databaseID); i++ {
		c := databaseID[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return fmt.Errorf("invalid database id %q", databaseID)
	}
	return nil
}

func databaseResourceName(projectID, databaseID string) string {
	return "projects/" + projectID + "/databases/" + databaseID
}

// parseDatabaseName parses projects/{project}/databases/{database}.
func parseDatabaseName(name string) (projectID, databaseID string, err error) {
	parts := strings.Split(name, "/")
	if len(parts) != 4 || parts[0] != "projects" || parts[1] == "" || parts[2] != "databases" || parts[3] == "" {
		return "", "", fmt.Errorf("invalid database name %q", name)
	}
	if err := validateDatabaseID(parts[3]); err != nil {
		return "", "", err
	}
	return parts[1], parts[3], nil
}

// parseDocumentsParent parses a parent rooted at projects/{project}/databases/{database}/documents,
// optionally followed by a document path (even number of segments).
func parseDocumentsParent(parent string) (projectID, databaseID string, err error) {
	trimmed := strings.TrimRight(parent, "/")
	parts := strings.Split(trimmed, "/")
	if len(parts) < 5 || parts[0] != "projects" || parts[1] == "" || parts[2] != "databases" || parts[3] == "" || parts[4] != "documents" {
		return "", "", fmt.Errorf("invalid parent %q", parent)
	}
	if err := validateDatabaseID(parts[3]); err != nil {
		return "", "", err
	}
	rest := parts[5:]
	if len(rest)%2 != 0 {
		return "", "", fmt.Errorf("invalid parent %q", parent)
	}
	for _, seg := range rest {
		if seg == "" {
			return "", "", fmt.Errorf("invalid parent %q", parent)
		}
	}
	return parts[1], parts[3], nil
}

func projectFromName(name string) (string, error) {
	parts := strings.Split(name, "/")
	if len(parts) < 2 || parts[0] != "projects" || parts[1] == "" {
		return "", fmt.Errorf("invalid resource name %q", name)
	}
	return parts[1], nil
}

// parseDocumentName parses
// projects/{project}/databases/{database}/documents/{collection}/{doc}[/...].
func parseDocumentName(name string) (projectID, databaseID, collectionID, documentID string, err error) {
	parts := strings.Split(name, "/")
	if len(parts) < 7 || parts[0] != "projects" || parts[1] == "" || parts[2] != "databases" || parts[3] == "" || parts[4] != "documents" {
		return "", "", "", "", fmt.Errorf("invalid document name %q", name)
	}
	if err := validateDatabaseID(parts[3]); err != nil {
		return "", "", "", "", err
	}
	rest := parts[5:]
	if len(rest) < 2 || len(rest)%2 != 0 {
		return "", "", "", "", fmt.Errorf("invalid document path in %q", name)
	}
	for _, seg := range rest {
		if seg == "" {
			return "", "", "", "", fmt.Errorf("invalid document path in %q", name)
		}
	}
	collectionID = rest[len(rest)-2]
	documentID = rest[len(rest)-1]
	return parts[1], parts[3], collectionID, documentID, nil
}

func parseDocPath(name string) (projectID, collectionID, documentID string, err error) {
	projectID, _, collectionID, documentID, err = parseDocumentName(name)
	return projectID, collectionID, documentID, err
}

// requireDocInProject ensures a document path belongs to the authorized project.
func requireDocInProject(path, projectID string) error {
	p, _, _, _, err := parseDocumentName(path)
	if err != nil {
		return err
	}
	if p != projectID {
		return fmt.Errorf("document %q is not in project %q", path, projectID)
	}
	return nil
}

// requireDocInProjectDatabase ensures a document path belongs to the authorized project and database.
func requireDocInProjectDatabase(path, projectID, databaseID string) error {
	p, db, _, _, err := parseDocumentName(path)
	if err != nil {
		return err
	}
	if p != projectID {
		return fmt.Errorf("document %q is not in project %q", path, projectID)
	}
	if db != databaseID {
		return fmt.Errorf("document %q is not in database %q", path, databaseID)
	}
	return nil
}

func (s *Service) ensureFirestoreDatabase(projectID, databaseID string) error {
	if projectID == "" || databaseID == "" || databaseID == defaultDatabaseID {
		return nil
	}
	if err := validateDatabaseID(databaseID); err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	if _, err := s.Store.EnsureFirestoreDatabase(projectID, databaseID); err != nil {
		return status.Errorf(codes.Internal, "firestore database metadata: %v", err)
	}
	return nil
}

func writeDocPath(w *firestorepb.Write) string {
	if w == nil {
		return ""
	}
	switch op := w.GetOperation().(type) {
	case *firestorepb.Write_Update:
		if op.Update != nil {
			return op.Update.GetName()
		}
	case *firestorepb.Write_Delete:
		return op.Delete
	case *firestorepb.Write_Transform:
		if op.Transform != nil {
			return op.Transform.GetDocument()
		}
	}
	return ""
}

func fieldsToJSON(fields map[string]*firestorepb.Value) (string, error) {
	if fields == nil {
		return "{}", nil
	}
	wrapper := &firestorepb.Document{Fields: fields}
	b, err := protojson.MarshalOptions{EmitUnpopulated: false}.Marshal(wrapper)
	if err != nil {
		return "", err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return "", err
	}
	f, ok := raw["fields"]
	if !ok {
		return "{}", nil
	}
	return string(f), nil
}

func fieldsFromJSON(raw string) (map[string]*firestorepb.Value, error) {
	if raw == "" || raw == "{}" {
		return map[string]*firestorepb.Value{}, nil
	}
	doc := &firestorepb.Document{}
	if err := protojson.Unmarshal([]byte(`{"fields":`+raw+`}`), doc); err != nil {
		return nil, err
	}
	if doc.Fields == nil {
		return map[string]*firestorepb.Value{}, nil
	}
	return doc.Fields, nil
}

func parseTime(s string) *timestamppb.Timestamp {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t, err = time.Parse(time.RFC3339, s)
		if err != nil {
			return timestamppb.Now()
		}
	}
	return timestamppb.New(t)
}

func (s *Service) toProto(d store.FirestoreDoc) (*firestorepb.Document, error) {
	fields, err := fieldsFromJSON(d.FieldsJSON)
	if err != nil {
		return nil, err
	}
	return &firestorepb.Document{
		Name:       d.Path,
		Fields:     fields,
		CreateTime: parseTime(d.CreateTime),
		UpdateTime: parseTime(d.UpdateTime),
	}, nil
}

func newDocID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// GetDocument implements Firestore.GetDocument.
func (s *Service) GetDocument(ctx context.Context, req *firestorepb.GetDocumentRequest) (*firestorepb.Document, error) {
	if req.GetName() == "" {
		return nil, status.Error(codes.InvalidArgument, "name is required")
	}
	projectID, _, _, _, err := parseDocumentName(req.GetName())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err := s.authorizeRead(ctx, projectID, req.GetName()); err != nil {
		return nil, err
	}
	d, ok, err := s.Store.GetFirestoreDoc(req.GetName())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	if !ok {
		return nil, status.Errorf(codes.NotFound, "Document '%s' not found", req.GetName())
	}
	return s.toProto(d)
}

// CreateDocument implements Firestore.CreateDocument.
func (s *Service) CreateDocument(ctx context.Context, req *firestorepb.CreateDocumentRequest) (*firestorepb.Document, error) {
	parent := req.GetParent()
	coll := req.GetCollectionId()
	if parent == "" || coll == "" || req.GetDocument() == nil {
		return nil, status.Error(codes.InvalidArgument, "parent, collection_id, and document are required")
	}
	projectID, databaseID, err := parseDocumentsParent(parent)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	docID := req.GetDocumentId()
	if docID == "" {
		docID = newDocID()
	}
	path := strings.TrimSuffix(parent, "/") + "/" + coll + "/" + docID
	if err := s.authorizeWrite(ctx, "datastore.entities.create", projectID, path); err != nil {
		return nil, err
	}
	if _, ok, err := s.Store.GetFirestoreDoc(path); err != nil {
		return nil, status.Errorf(codes.Internal, "%v", err)
	} else if ok {
		return nil, status.Errorf(codes.AlreadyExists, "Document already exists: %s", path)
	}
	fieldsJSON, err := fieldsToJSON(req.GetDocument().GetFields())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "fields: %v", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	d := store.FirestoreDoc{
		Path: path, ProjectID: projectID, CollectionID: coll, DocumentID: docID,
		FieldsJSON: fieldsJSON, CreateTime: now, UpdateTime: now,
	}
	if err := s.Store.PutFirestoreDoc(d); err != nil {
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	if err := s.ensureFirestoreDatabase(projectID, databaseID); err != nil {
		return nil, err
	}
	return s.toProto(d)
}

// UpdateDocument implements Firestore.UpdateDocument.
// When update_mask is set, only masked top-level fields are merged; otherwise fields replace the document.
func (s *Service) UpdateDocument(ctx context.Context, req *firestorepb.UpdateDocumentRequest) (*firestorepb.Document, error) {
	doc := req.GetDocument()
	if doc == nil || doc.GetName() == "" {
		return nil, status.Error(codes.InvalidArgument, "document.name is required")
	}
	projectID, databaseID, coll, docID, err := parseDocumentName(doc.GetName())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err := s.authorizeWrite(ctx, "datastore.entities.update", projectID, doc.GetName()); err != nil {
		return nil, err
	}
	existing, ok, err := s.Store.GetFirestoreDoc(doc.GetName())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	if !ok {
		return nil, status.Errorf(codes.NotFound, "Document '%s' not found", doc.GetName())
	}
	fieldsJSON, err := applyFieldMaskJSON(existing.FieldsJSON, doc.GetFields(), req.GetUpdateMask())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "fields: %v", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	d := store.FirestoreDoc{
		Path: doc.GetName(), ProjectID: projectID, CollectionID: coll, DocumentID: docID,
		FieldsJSON: fieldsJSON, CreateTime: existing.CreateTime, UpdateTime: now,
	}
	if err := s.Store.PutFirestoreDoc(d); err != nil {
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	if err := s.ensureFirestoreDatabase(projectID, databaseID); err != nil {
		return nil, err
	}
	return s.toProto(d)
}

// DeleteDocument implements Firestore.DeleteDocument.
func (s *Service) DeleteDocument(ctx context.Context, req *firestorepb.DeleteDocumentRequest) (*emptypb.Empty, error) {
	if req.GetName() == "" {
		return nil, status.Error(codes.InvalidArgument, "name is required")
	}
	projectID, databaseID, _, _, err := parseDocumentName(req.GetName())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if _, err := s.require(ctx, "datastore.entities.delete", projectID); err != nil {
		return nil, err
	}
	ok, err := s.Store.DeleteFirestoreDoc(req.GetName())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	if !ok {
		return nil, status.Errorf(codes.NotFound, "Document '%s' not found", req.GetName())
	}
	if err := s.ensureFirestoreDatabase(projectID, databaseID); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

// ListDocuments implements Firestore.ListDocuments.
func (s *Service) ListDocuments(ctx context.Context, req *firestorepb.ListDocumentsRequest) (*firestorepb.ListDocumentsResponse, error) {
	parent := req.GetParent()
	coll := req.GetCollectionId()
	if parent == "" || coll == "" {
		return nil, status.Error(codes.InvalidArgument, "parent and collection_id are required")
	}
	projectID, _, err := parseDocumentsParent(parent)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if _, err := s.require(ctx, "datastore.entities.list", projectID); err != nil {
		return nil, err
	}
	pageSize := int(req.GetPageSize())
	docs, err := s.Store.ListFirestoreDocs(projectID, parent, coll, pageSize)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	out := make([]*firestorepb.Document, 0, len(docs))
	for _, d := range docs {
		p, err := s.toProto(d)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "%v", err)
		}
		out = append(out, p)
	}
	return &firestorepb.ListDocumentsResponse{Documents: out}, nil
}

// BatchGetDocuments implements Firestore.BatchGetDocuments (server streaming).
func (s *Service) BatchGetDocuments(req *firestorepb.BatchGetDocumentsRequest, stream firestorepb.Firestore_BatchGetDocumentsServer) error {
	if len(req.GetDocuments()) == 0 {
		return status.Error(codes.InvalidArgument, "documents is required")
	}
	var projectID, databaseID string
	var err error
	if db := strings.TrimSpace(req.GetDatabase()); db != "" {
		projectID, databaseID, err = parseDatabaseName(db)
	} else {
		projectID, databaseID, _, _, err = parseDocumentName(req.GetDocuments()[0])
	}
	if err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	if _, err := s.require(stream.Context(), "datastore.entities.get", projectID); err != nil {
		return err
	}
	for _, name := range req.GetDocuments() {
		if err := requireDocInProjectDatabase(name, projectID, databaseID); err != nil {
			return status.Error(codes.InvalidArgument, err.Error())
		}
	}
	readTime := timestamppb.Now()
	for _, name := range req.GetDocuments() {
		d, ok, err := s.Store.GetFirestoreDoc(name)
		if err != nil {
			return status.Errorf(codes.Internal, "%v", err)
		}
		if !ok {
			if err := stream.Send(&firestorepb.BatchGetDocumentsResponse{
				Result:   &firestorepb.BatchGetDocumentsResponse_Missing{Missing: name},
				ReadTime: readTime,
			}); err != nil {
				return err
			}
			continue
		}
		p, err := s.toProto(d)
		if err != nil {
			return status.Errorf(codes.Internal, "%v", err)
		}
		if err := stream.Send(&firestorepb.BatchGetDocumentsResponse{
			Result:   &firestorepb.BatchGetDocumentsResponse_Found{Found: p},
			ReadTime: readTime,
		}); err != nil {
			return err
		}
	}
	return nil
}

// BatchWrite implements Firestore.BatchWrite (non-transactional writes).
func (s *Service) BatchWrite(ctx context.Context, req *firestorepb.BatchWriteRequest) (*firestorepb.BatchWriteResponse, error) {
	if req.GetDatabase() == "" {
		return nil, status.Error(codes.InvalidArgument, "database is required")
	}
	projectID, databaseID, err := parseDatabaseName(req.GetDatabase())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if _, err := s.requirePermissions(ctx, projectID, permissionsForWrites(req.GetWrites())...); err != nil {
		return nil, err
	}
	for _, w := range req.GetWrites() {
		if path := writeDocPath(w); path != "" {
			if err := requireDocInProjectDatabase(path, projectID, databaseID); err != nil {
				return nil, status.Error(codes.InvalidArgument, err.Error())
			}
		}
	}
	statusOut := make([]*rpcstatus.Status, 0, len(req.GetWrites()))
	writeResults := make([]*firestorepb.WriteResult, 0, len(req.GetWrites()))
	anyApplied := false
	for _, w := range req.GetWrites() {
		wr, st := s.applyWrite(projectID, w)
		statusOut = append(statusOut, st)
		writeResults = append(writeResults, wr)
		if st.GetCode() == int32(codes.OK) {
			anyApplied = true
		}
	}
	if anyApplied {
		if err := s.ensureFirestoreDatabase(projectID, databaseID); err != nil {
			return nil, err
		}
	}
	return &firestorepb.BatchWriteResponse{WriteResults: writeResults, Status: statusOut}, nil
}

func (s *Service) applyWrite(projectID string, w *firestorepb.Write) (*firestorepb.WriteResult, *rpcstatus.Status) {
	now := timestamppb.Now()
	wr := &firestorepb.WriteResult{UpdateTime: now}
	switch op := w.GetOperation().(type) {
	case *firestorepb.Write_Update:
		doc := op.Update
		if doc == nil || doc.GetName() == "" {
			return wr, &rpcstatus.Status{Code: int32(codes.InvalidArgument), Message: "update name required"}
		}
		_, coll, docID, err := parseDocPath(doc.GetName())
		if err != nil {
			return wr, &rpcstatus.Status{Code: int32(codes.InvalidArgument), Message: err.Error()}
		}
		existing, ok, err := s.Store.GetFirestoreDoc(doc.GetName())
		if err != nil {
			return wr, &rpcstatus.Status{Code: int32(codes.Internal), Message: err.Error()}
		}
		existingJSON := "{}"
		createTime := now.AsTime().UTC().Format(time.RFC3339Nano)
		if ok {
			existingJSON = existing.FieldsJSON
			createTime = existing.CreateTime
		}
		fieldsJSON, err := applyFieldMaskJSON(existingJSON, doc.GetFields(), w.GetUpdateMask())
		if err != nil {
			return wr, &rpcstatus.Status{Code: int32(codes.InvalidArgument), Message: err.Error()}
		}
		var transformResults []*firestorepb.Value
		if len(w.GetUpdateTransforms()) > 0 {
			fieldsJSON, transformResults, err = applyFieldTransforms(fieldsJSON, w.GetUpdateTransforms(), now)
			if err != nil {
				return wr, &rpcstatus.Status{Code: int32(codes.InvalidArgument), Message: err.Error()}
			}
			wr.TransformResults = transformResults
		}
		d := store.FirestoreDoc{
			Path: doc.GetName(), ProjectID: projectID, CollectionID: coll, DocumentID: docID,
			FieldsJSON: fieldsJSON, CreateTime: createTime, UpdateTime: createTime,
		}
		if ok {
			d.UpdateTime = now.AsTime().UTC().Format(time.RFC3339Nano)
		} else {
			d.UpdateTime = now.AsTime().UTC().Format(time.RFC3339Nano)
		}
		if err := s.Store.PutFirestoreDoc(d); err != nil {
			return wr, &rpcstatus.Status{Code: int32(codes.Internal), Message: err.Error()}
		}
		return wr, &rpcstatus.Status{Code: int32(codes.OK)}
	case *firestorepb.Write_Delete:
		ok, err := s.Store.DeleteFirestoreDoc(op.Delete)
		if err != nil {
			return wr, &rpcstatus.Status{Code: int32(codes.Internal), Message: err.Error()}
		}
		if !ok {
			return wr, &rpcstatus.Status{Code: int32(codes.NotFound), Message: "not found"}
		}
		return wr, &rpcstatus.Status{Code: int32(codes.OK)}
	case *firestorepb.Write_Transform:
		tr := op.Transform
		if tr == nil || tr.GetDocument() == "" {
			return wr, &rpcstatus.Status{Code: int32(codes.InvalidArgument), Message: "transform document required"}
		}
		_, coll, docID, err := parseDocPath(tr.GetDocument())
		if err != nil {
			return wr, &rpcstatus.Status{Code: int32(codes.InvalidArgument), Message: err.Error()}
		}
		existing, ok, err := s.Store.GetFirestoreDoc(tr.GetDocument())
		if err != nil {
			return wr, &rpcstatus.Status{Code: int32(codes.Internal), Message: err.Error()}
		}
		existingJSON := "{}"
		createTime := now.AsTime().UTC().Format(time.RFC3339Nano)
		if ok {
			existingJSON = existing.FieldsJSON
			createTime = existing.CreateTime
		}
		fieldsJSON, transformResults, err := applyFieldTransforms(existingJSON, tr.GetFieldTransforms(), now)
		if err != nil {
			return wr, &rpcstatus.Status{Code: int32(codes.InvalidArgument), Message: err.Error()}
		}
		wr.TransformResults = transformResults
		d := store.FirestoreDoc{
			Path: tr.GetDocument(), ProjectID: projectID, CollectionID: coll, DocumentID: docID,
			FieldsJSON: fieldsJSON, CreateTime: createTime, UpdateTime: now.AsTime().UTC().Format(time.RFC3339Nano),
		}
		if err := s.Store.PutFirestoreDoc(d); err != nil {
			return wr, &rpcstatus.Status{Code: int32(codes.Internal), Message: err.Error()}
		}
		return wr, &rpcstatus.Status{Code: int32(codes.OK)}
	default:
		return wr, &rpcstatus.Status{Code: int32(codes.Unimplemented), Message: "write operation not supported in lab"}
	}
}

// Commit applies writes atomically in one SQLite transaction.
// Transaction bytes from BeginTransaction are accepted and cleared (single-shot token).
// current_document exists / not-exists preconditions are enforced (fail-closed).
func (s *Service) Commit(ctx context.Context, req *firestorepb.CommitRequest) (*firestorepb.CommitResponse, error) {
	if req.GetDatabase() == "" {
		return nil, status.Error(codes.InvalidArgument, "database is required")
	}
	projectID, databaseID, err := parseDatabaseName(req.GetDatabase())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if _, err := s.requirePermissions(ctx, projectID, permissionsForWrites(req.GetWrites())...); err != nil {
		return nil, err
	}
	for _, w := range req.GetWrites() {
		if path := writeDocPath(w); path != "" {
			if err := requireDocInProjectDatabase(path, projectID, databaseID); err != nil {
				return nil, status.Error(codes.InvalidArgument, err.Error())
			}
		}
	}
	canonicalDatabase := databaseResourceName(projectID, databaseID)
	if len(req.GetTransaction()) > 0 {
		ok, err := s.Store.ConsumeFirestoreTransaction(string(req.GetTransaction()), canonicalDatabase)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "%v", err)
		}
		if !ok {
			return nil, status.Error(codes.InvalidArgument, "transaction not found or already used")
		}
	}

	now := timestamppb.Now()
	var puts []store.FirestoreDoc
	var deletes []string
	results := make([]*firestorepb.WriteResult, 0, len(req.GetWrites()))

	// Stage all writes in memory first; abort on any precondition / transform failure.
	for _, w := range req.GetWrites() {
		doc, delPath, wr, st := s.stageWrite(projectID, w, now)
		if st.GetCode() != int32(codes.OK) {
			return nil, status.Error(codes.Code(st.GetCode()), st.GetMessage())
		}
		if delPath != "" {
			deletes = append(deletes, delPath)
		}
		if doc != nil {
			puts = append(puts, *doc)
		}
		results = append(results, wr)
	}
	if err := s.Store.ApplyFirestoreWritesAtomic(puts, deletes); err != nil {
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	if len(puts) > 0 || len(deletes) > 0 {
		if err := s.ensureFirestoreDatabase(projectID, databaseID); err != nil {
			return nil, err
		}
	}
	return &firestorepb.CommitResponse{WriteResults: results, CommitTime: now}, nil
}

func (s *Service) stageWrite(projectID string, w *firestorepb.Write, now *timestamppb.Timestamp) (*store.FirestoreDoc, string, *firestorepb.WriteResult, *rpcstatus.Status) {
	wr := &firestorepb.WriteResult{UpdateTime: now}
	switch op := w.GetOperation().(type) {
	case *firestorepb.Write_Update:
		doc := op.Update
		if doc == nil || doc.GetName() == "" {
			return nil, "", wr, &rpcstatus.Status{Code: int32(codes.InvalidArgument), Message: "update name required"}
		}
		_, coll, docID, err := parseDocPath(doc.GetName())
		if err != nil {
			return nil, "", wr, &rpcstatus.Status{Code: int32(codes.InvalidArgument), Message: err.Error()}
		}
		existing, ok, err := s.Store.GetFirestoreDoc(doc.GetName())
		if err != nil {
			return nil, "", wr, &rpcstatus.Status{Code: int32(codes.Internal), Message: err.Error()}
		}
		if st := checkCurrentDocument(w.GetCurrentDocument(), ok); st != nil {
			return nil, "", wr, st
		}
		existingJSON := "{}"
		createTime := now.AsTime().UTC().Format(time.RFC3339Nano)
		if ok {
			existingJSON = existing.FieldsJSON
			createTime = existing.CreateTime
		}
		fieldsJSON, err := applyFieldMaskJSON(existingJSON, doc.GetFields(), w.GetUpdateMask())
		if err != nil {
			return nil, "", wr, &rpcstatus.Status{Code: int32(codes.InvalidArgument), Message: err.Error()}
		}
		var transformResults []*firestorepb.Value
		if len(w.GetUpdateTransforms()) > 0 {
			fieldsJSON, transformResults, err = applyFieldTransforms(fieldsJSON, w.GetUpdateTransforms(), now)
			if err != nil {
				return nil, "", wr, &rpcstatus.Status{Code: int32(codes.InvalidArgument), Message: err.Error()}
			}
			wr.TransformResults = transformResults
		}
		d := store.FirestoreDoc{
			Path: doc.GetName(), ProjectID: projectID, CollectionID: coll, DocumentID: docID,
			FieldsJSON: fieldsJSON, CreateTime: createTime, UpdateTime: now.AsTime().UTC().Format(time.RFC3339Nano),
		}
		return &d, "", wr, &rpcstatus.Status{Code: int32(codes.OK)}
	case *firestorepb.Write_Delete:
		existing, ok, err := s.Store.GetFirestoreDoc(op.Delete)
		if err != nil {
			return nil, "", wr, &rpcstatus.Status{Code: int32(codes.Internal), Message: err.Error()}
		}
		_ = existing
		if st := checkCurrentDocument(w.GetCurrentDocument(), ok); st != nil {
			return nil, "", wr, st
		}
		if !ok {
			return nil, "", wr, &rpcstatus.Status{Code: int32(codes.NotFound), Message: "not found"}
		}
		return nil, op.Delete, wr, &rpcstatus.Status{Code: int32(codes.OK)}
	case *firestorepb.Write_Transform:
		tr := op.Transform
		if tr == nil || tr.GetDocument() == "" {
			return nil, "", wr, &rpcstatus.Status{Code: int32(codes.InvalidArgument), Message: "transform document required"}
		}
		_, coll, docID, err := parseDocPath(tr.GetDocument())
		if err != nil {
			return nil, "", wr, &rpcstatus.Status{Code: int32(codes.InvalidArgument), Message: err.Error()}
		}
		existing, ok, err := s.Store.GetFirestoreDoc(tr.GetDocument())
		if err != nil {
			return nil, "", wr, &rpcstatus.Status{Code: int32(codes.Internal), Message: err.Error()}
		}
		if st := checkCurrentDocument(w.GetCurrentDocument(), ok); st != nil {
			return nil, "", wr, st
		}
		existingJSON := "{}"
		createTime := now.AsTime().UTC().Format(time.RFC3339Nano)
		if ok {
			existingJSON = existing.FieldsJSON
			createTime = existing.CreateTime
		}
		fieldsJSON, transformResults, err := applyFieldTransforms(existingJSON, tr.GetFieldTransforms(), now)
		if err != nil {
			return nil, "", wr, &rpcstatus.Status{Code: int32(codes.InvalidArgument), Message: err.Error()}
		}
		wr.TransformResults = transformResults
		d := store.FirestoreDoc{
			Path: tr.GetDocument(), ProjectID: projectID, CollectionID: coll, DocumentID: docID,
			FieldsJSON: fieldsJSON, CreateTime: createTime, UpdateTime: now.AsTime().UTC().Format(time.RFC3339Nano),
		}
		return &d, "", wr, &rpcstatus.Status{Code: int32(codes.OK)}
	default:
		return nil, "", wr, &rpcstatus.Status{Code: int32(codes.Unimplemented), Message: "write operation not supported in lab"}
	}
}

func checkCurrentDocument(pre *firestorepb.Precondition, exists bool) *rpcstatus.Status {
	if pre == nil {
		return nil
	}
	switch c := pre.GetConditionType().(type) {
	case *firestorepb.Precondition_Exists:
		if c.Exists && !exists {
			return &rpcstatus.Status{Code: int32(codes.NotFound), Message: "document does not exist"}
		}
		if !c.Exists && exists {
			return &rpcstatus.Status{Code: int32(codes.AlreadyExists), Message: "document already exists"}
		}
	case *firestorepb.Precondition_UpdateTime:
		// Lab: update_time precondition not evaluated beyond existence of the field.
		_ = c
	}
	return nil
}

// RunQuery implements a lab subset: collection or collection-group scans with
// EQUAL / IN / ARRAY_CONTAINS / single-field inequality, ORDER BY, and LIMIT.
func (s *Service) RunQuery(req *firestorepb.RunQueryRequest, stream firestorepb.Firestore_RunQueryServer) error {
	parent := req.GetParent()
	if parent == "" {
		return status.Error(codes.InvalidArgument, "parent is required")
	}
	projectID, databaseID, err := parseDocumentsParent(parent)
	if err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	if _, err := s.require(stream.Context(), "datastore.entities.list", projectID); err != nil {
		return err
	}
	sq := req.GetStructuredQuery()
	if sq == nil || len(sq.GetFrom()) == 0 {
		return status.Error(codes.InvalidArgument, "structured_query.from is required")
	}
	from := sq.GetFrom()[0]
	coll := from.GetCollectionId()
	filter, hasFilter, err := extractSimpleFilter(sq.GetWhere())
	if err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	var docs []store.FirestoreDoc
	if from.GetAllDescendants() {
		docs, err = s.Store.ListFirestoreDocsByCollectionInDatabase(projectID, databaseID, coll, 1000)
	} else {
		docs, err = s.Store.ListFirestoreDocs(projectID, parent, coll, 1000)
	}
	if err != nil {
		return status.Errorf(codes.Internal, "%v", err)
	}
	matched := make([]store.FirestoreDoc, 0, len(docs))
	for _, d := range docs {
		if hasFilter {
			ok, err := matchSimpleFilter(d.FieldsJSON, filter)
			if err != nil {
				return status.Errorf(codes.Internal, "%v", err)
			}
			if !ok {
				continue
			}
		}
		matched = append(matched, d)
	}
	if err := orderFirestoreDocs(matched, sq.GetOrderBy()); err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	if lim := sq.GetLimit(); lim != nil && lim.GetValue() >= 0 && int(lim.GetValue()) < len(matched) {
		matched = matched[:lim.GetValue()]
	}
	readTime := timestamppb.Now()
	for _, d := range matched {
		p, err := s.toProto(d)
		if err != nil {
			return status.Errorf(codes.Internal, "%v", err)
		}
		if err := stream.Send(&firestorepb.RunQueryResponse{Document: p, ReadTime: readTime}); err != nil {
			return err
		}
	}
	return nil
}

// PartitionQuery returns a single empty cursor partition (lab stub: one logical partition).
func (s *Service) PartitionQuery(ctx context.Context, req *firestorepb.PartitionQueryRequest) (*firestorepb.PartitionQueryResponse, error) {
	parent := req.GetParent()
	if parent == "" {
		return nil, status.Error(codes.InvalidArgument, "parent is required")
	}
	projectID, _, err := parseDocumentsParent(parent)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if _, err := s.require(ctx, "datastore.entities.list", projectID); err != nil {
		return nil, err
	}
	if req.GetStructuredQuery() == nil || len(req.GetStructuredQuery().GetFrom()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "structured_query.from is required")
	}
	return &firestorepb.PartitionQueryResponse{
		Partitions: []*firestorepb.Cursor{{}},
	}, nil
}

type simpleFilter struct {
	field string
	op    firestorepb.StructuredQuery_FieldFilter_Operator
	want  *firestorepb.Value
}

func extractSimpleFilter(filter *firestorepb.StructuredQuery_Filter) (simpleFilter, bool, error) {
	if filter == nil {
		return simpleFilter{}, false, nil
	}
	ff := filter.GetFieldFilter()
	if ff == nil {
		return simpleFilter{}, false, fmt.Errorf("only FieldFilter is supported in this lab")
	}
	op := ff.GetOp()
	switch op {
	case firestorepb.StructuredQuery_FieldFilter_EQUAL,
		firestorepb.StructuredQuery_FieldFilter_IN,
		firestorepb.StructuredQuery_FieldFilter_ARRAY_CONTAINS,
		firestorepb.StructuredQuery_FieldFilter_LESS_THAN,
		firestorepb.StructuredQuery_FieldFilter_LESS_THAN_OR_EQUAL,
		firestorepb.StructuredQuery_FieldFilter_GREATER_THAN,
		firestorepb.StructuredQuery_FieldFilter_GREATER_THAN_OR_EQUAL:
		return simpleFilter{field: ff.GetField().GetFieldPath(), op: op, want: ff.GetValue()}, true, nil
	default:
		return simpleFilter{}, false, fmt.Errorf("unsupported field filter op %v", op)
	}
}

func matchSimpleFilter(fieldsJSON string, f simpleFilter) (bool, error) {
	fields, err := fieldsFromJSON(fieldsJSON)
	if err != nil {
		return false, err
	}
	got, ok := fields[f.field]
	if !ok {
		return false, nil
	}
	switch f.op {
	case firestorepb.StructuredQuery_FieldFilter_EQUAL:
		return valuesEqual(got, f.want)
	case firestorepb.StructuredQuery_FieldFilter_LESS_THAN,
		firestorepb.StructuredQuery_FieldFilter_LESS_THAN_OR_EQUAL,
		firestorepb.StructuredQuery_FieldFilter_GREATER_THAN,
		firestorepb.StructuredQuery_FieldFilter_GREATER_THAN_OR_EQUAL:
		cmp, err := compareValues(got, f.want)
		if err != nil {
			return false, err
		}
		switch f.op {
		case firestorepb.StructuredQuery_FieldFilter_LESS_THAN:
			return cmp < 0, nil
		case firestorepb.StructuredQuery_FieldFilter_LESS_THAN_OR_EQUAL:
			return cmp <= 0, nil
		case firestorepb.StructuredQuery_FieldFilter_GREATER_THAN:
			return cmp > 0, nil
		default:
			return cmp >= 0, nil
		}
	case firestorepb.StructuredQuery_FieldFilter_IN:
		arr := f.want.GetArrayValue()
		if arr == nil {
			return false, fmt.Errorf("IN filter value must be an array")
		}
		for _, cand := range arr.GetValues() {
			eq, err := valuesEqual(got, cand)
			if err != nil {
				return false, err
			}
			if eq {
				return true, nil
			}
		}
		return false, nil
	case firestorepb.StructuredQuery_FieldFilter_ARRAY_CONTAINS:
		arr := got.GetArrayValue()
		if arr == nil {
			return false, nil
		}
		for _, el := range arr.GetValues() {
			eq, err := valuesEqual(el, f.want)
			if err != nil {
				return false, err
			}
			if eq {
				return true, nil
			}
		}
		return false, nil
	default:
		return false, fmt.Errorf("unsupported filter op")
	}
}

func valuesEqual(a, b *firestorepb.Value) (bool, error) {
	if a == nil || b == nil {
		return a == b, nil
	}
	gb, err := protojson.Marshal(a)
	if err != nil {
		return false, err
	}
	wb, err := protojson.Marshal(b)
	if err != nil {
		return false, err
	}
	return string(gb) == string(wb), nil
}

func compareValues(a, b *firestorepb.Value) (int, error) {
	if a == nil || b == nil {
		return 0, fmt.Errorf("cannot compare nil values")
	}
	if ai, ok := asNumber(a); ok {
		if bi, ok := asNumber(b); ok {
			switch {
			case ai < bi:
				return -1, nil
			case ai > bi:
				return 1, nil
			default:
				return 0, nil
			}
		}
	}
	as := a.GetStringValue()
	bs := b.GetStringValue()
	if a.GetValueType() != nil && b.GetValueType() != nil {
		if _, ok := a.GetValueType().(*firestorepb.Value_StringValue); ok {
			if _, ok := b.GetValueType().(*firestorepb.Value_StringValue); ok {
				return strings.Compare(as, bs), nil
			}
		}
	}
	return 0, fmt.Errorf("unsupported inequality value types")
}

func asNumber(v *firestorepb.Value) (float64, bool) {
	switch t := v.GetValueType().(type) {
	case *firestorepb.Value_IntegerValue:
		return float64(t.IntegerValue), true
	case *firestorepb.Value_DoubleValue:
		return t.DoubleValue, true
	default:
		return 0, false
	}
}

func orderFirestoreDocs(docs []store.FirestoreDoc, orders []*firestorepb.StructuredQuery_Order) error {
	if len(orders) == 0 {
		return nil
	}
	field := orders[0].GetField().GetFieldPath()
	if field == "" {
		return fmt.Errorf("order_by field is required")
	}
	desc := orders[0].GetDirection() == firestorepb.StructuredQuery_DESCENDING
	sort.SliceStable(docs, func(i, j int) bool {
		fi, _ := fieldsFromJSON(docs[i].FieldsJSON)
		fj, _ := fieldsFromJSON(docs[j].FieldsJSON)
		vi, oki := fi[field]
		vj, okj := fj[field]
		if !oki && !okj {
			return docs[i].Path < docs[j].Path
		}
		if !oki {
			return !desc
		}
		if !okj {
			return desc
		}
		cmp, err := compareValues(vi, vj)
		if err != nil {
			return docs[i].Path < docs[j].Path
		}
		if desc {
			return cmp > 0
		}
		return cmp < 0
	})
	return nil
}

func applyFieldTransforms(fieldsJSON string, transforms []*firestorepb.DocumentTransform_FieldTransform, now *timestamppb.Timestamp) (string, []*firestorepb.Value, error) {
	fields, err := fieldsFromJSON(fieldsJSON)
	if err != nil {
		return "", nil, err
	}
	results := make([]*firestorepb.Value, 0, len(transforms))
	for _, t := range transforms {
		path := topLevelField(t.GetFieldPath())
		if path == "" {
			return "", nil, fmt.Errorf("field_path is required")
		}
		var result *firestorepb.Value
		switch tt := t.GetTransformType().(type) {
		case *firestorepb.DocumentTransform_FieldTransform_SetToServerValue:
			if tt.SetToServerValue != firestorepb.DocumentTransform_FieldTransform_REQUEST_TIME {
				return "", nil, fmt.Errorf("only REQUEST_TIME server value is supported")
			}
			result = &firestorepb.Value{ValueType: &firestorepb.Value_TimestampValue{TimestampValue: now}}
			fields[path] = result
		case *firestorepb.DocumentTransform_FieldTransform_Increment:
			inc := tt.Increment
			cur := fields[path]
			var next float64
			if cur != nil {
				if n, ok := asNumber(cur); ok {
					next = n
				}
			}
			n, ok := asNumber(inc)
			if !ok {
				return "", nil, fmt.Errorf("increment value must be numeric")
			}
			next += n
			if isIntegerValue(inc) && (cur == nil || isIntegerValue(cur)) {
				result = &firestorepb.Value{ValueType: &firestorepb.Value_IntegerValue{IntegerValue: int64(next)}}
			} else {
				result = &firestorepb.Value{ValueType: &firestorepb.Value_DoubleValue{DoubleValue: next}}
			}
			fields[path] = result
		default:
			return "", nil, fmt.Errorf("unsupported field transform")
		}
		results = append(results, result)
	}
	out, err := fieldsToJSON(fields)
	if err != nil {
		return "", nil, err
	}
	return out, results, nil
}

func isIntegerValue(v *firestorepb.Value) bool {
	if v == nil {
		return false
	}
	_, ok := v.GetValueType().(*firestorepb.Value_IntegerValue)
	return ok
}

func applyFieldMaskJSON(existingJSON string, incoming map[string]*firestorepb.Value, mask *firestorepb.DocumentMask) (string, error) {
	if mask == nil {
		return fieldsToJSON(incoming)
	}
	paths := mask.GetFieldPaths()
	existing, err := fieldsFromJSON(existingJSON)
	if err != nil {
		return "", err
	}
	if len(paths) == 0 {
		return fieldsToJSON(existing)
	}
	merged := make(map[string]*firestorepb.Value, len(existing)+len(paths))
	for k, v := range existing {
		merged[k] = v
	}
	for _, path := range paths {
		top := topLevelField(path)
		if top == "" {
			continue
		}
		if v, ok := incoming[top]; ok {
			merged[top] = v
		} else {
			delete(merged, top)
		}
	}
	return fieldsToJSON(merged)
}

func topLevelField(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	if i := strings.IndexByte(path, '.'); i >= 0 {
		return path[:i]
	}
	return path
}

// BeginTransaction returns a lab UUID token. No isolation is provided; Commit accepts the token once.
func (s *Service) BeginTransaction(ctx context.Context, req *firestorepb.BeginTransactionRequest) (*firestorepb.BeginTransactionResponse, error) {
	if req.GetDatabase() == "" {
		return nil, status.Error(codes.InvalidArgument, "database is required")
	}
	projectID, databaseID, err := parseDatabaseName(req.GetDatabase())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if _, err := s.require(ctx, "datastore.entities.update", projectID); err != nil {
		return nil, err
	}
	token := uuid.NewString()
	if err := s.Store.PutFirestoreTransaction(token, databaseResourceName(projectID, databaseID), projectID); err != nil {
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	if err := s.ensureFirestoreDatabase(projectID, databaseID); err != nil {
		return nil, err
	}
	return &firestorepb.BeginTransactionResponse{Transaction: []byte(token)}, nil
}

// Rollback clears a lab transaction token.
func (s *Service) Rollback(ctx context.Context, req *firestorepb.RollbackRequest) (*emptypb.Empty, error) {
	if req.GetDatabase() == "" {
		return nil, status.Error(codes.InvalidArgument, "database is required")
	}
	if len(req.GetTransaction()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "transaction is required")
	}
	projectID, databaseID, err := parseDatabaseName(req.GetDatabase())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if _, err := s.require(ctx, "datastore.entities.update", projectID); err != nil {
		return nil, err
	}
	ok, err := s.Store.DeleteFirestoreTransactionForDatabase(string(req.GetTransaction()), databaseResourceName(projectID, databaseID))
	if err != nil {
		return nil, status.Errorf(codes.Internal, "%v", err)
	}
	if !ok {
		return nil, status.Error(codes.InvalidArgument, "transaction not found")
	}
	return &emptypb.Empty{}, nil
}

// Listen is not implemented.
func (s *Service) Listen(firestorepb.Firestore_ListenServer) error {
	return gcperrors.GRPC(gcperrors.StatusUnimplemented, "Listen is not implemented in this lab emulator")
}
