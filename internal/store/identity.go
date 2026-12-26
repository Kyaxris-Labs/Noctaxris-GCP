package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
)

// Project is a Cloud Resource Manager project row.
type Project struct {
	ID          string
	DisplayName string
	State       string
	LabelsJSON  string
	// Parent is organizations/... or folders/.... Empty means the project has no CRM parent.
	Parent    string
	CreatedAt string
}

// LabProjectNumber is the CRM v1 projectNumber theatre for a project id.
// VPC-SC perimeter resources may list projects/{number} using this value.
func LabProjectNumber(id string) string {
	return labNumericID(id)
}

// LabOrganizationNumber is a deterministic numeric organization number for
// an organization id when the lab slug is not itself numeric.
func LabOrganizationNumber(id string) string {
	return labNumericID(id)
}

func labNumericID(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return ""
	}
	var n uint64
	for i := 0; i < len(id); i++ {
		n = n*131 + uint64(id[i])
	}
	n = n % 1e12
	if n == 0 {
		n = 1
	}
	return strconv.FormatUint(n, 10)
}

// ServiceAccount is an IAM service account row.
type ServiceAccount struct {
	ProjectID   string
	Email       string
	UniqueID    string
	DisplayName string
	Disabled    bool
	DeletedAt   string
	CreatedAt   string
}

// ServiceAccountKey is an IAM service account key row (private material sealed).
type ServiceAccountKey struct {
	Name            string
	SAEmail         string
	KeyAlgorithm    string
	PrivateKeyType  string
	PrivateKeyData  []byte // sealed ciphertext at rest
	ValidAfterTime  string
	ValidBeforeTime string
	CreatedAt       string
}

// ServiceUsage is a Service Usage row for a project.
type ServiceUsage struct {
	ProjectID   string
	ServiceName string
	State       string
}

func scanProject(row interface {
	Scan(dest ...any) error
}) (Project, error) {
	var p Project
	err := row.Scan(&p.ID, &p.DisplayName, &p.State, &p.LabelsJSON, &p.Parent, &p.CreatedAt)
	if err != nil {
		return Project{}, err
	}
	if p.LabelsJSON == "" {
		p.LabelsJSON = "{}"
	}
	return p, nil
}

const projectSelectCols = `id, display_name, state, COALESCE(labels_json, '{}'), COALESCE(parent, ''), created_at`

// GetProject loads a project by id.
func (s *Store) GetProject(id string) (Project, bool, error) {
	p, err := scanProject(s.db.QueryRow(
		`SELECT `+projectSelectCols+` FROM projects WHERE id = ?`,
		id,
	))
	if err == sql.ErrNoRows {
		return Project{}, false, nil
	}
	if err != nil {
		return Project{}, false, err
	}
	return p, true, nil
}

// ListProjects returns all seeded projects ordered by id.
func (s *Store) ListProjects() ([]Project, error) {
	rows, err := s.db.Query(
		`SELECT ` + projectSelectCols + ` FROM projects ORDER BY id`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Project
	for rows.Next() {
		p, err := scanProject(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// SearchProjects returns projects whose id or display name contains query (case-insensitive).
// Empty query returns all projects.
func (s *Store) SearchProjects(query string) ([]Project, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return s.ListProjects()
	}
	like := "%" + strings.ToLower(query) + "%"
	rows, err := s.db.Query(
		`SELECT `+projectSelectCols+` FROM projects
		 WHERE lower(id) LIKE ? OR lower(display_name) LIKE ?
		 ORDER BY id`,
		like, like,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Project
	for rows.Next() {
		p, err := scanProject(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// CreateProject inserts a CRM project row. created=false when the id exists.
// Lab-lite: no delete, no LRO, no billing account. State defaults to ACTIVE.
func (s *Store) CreateProject(p Project) (Project, bool, error) {
	p.ID = strings.TrimSpace(p.ID)
	if p.ID == "" || p.ID == "-" || strings.ContainsAny(p.ID, "/: \t\n") {
		return Project{}, false, fmt.Errorf("project id required")
	}
	if p.DisplayName == "" {
		p.DisplayName = p.ID
	}
	if p.State == "" {
		p.State = "ACTIVE"
	}
	if p.LabelsJSON == "" {
		p.LabelsJSON = "{}"
	}
	// An omitted parent is the lab organization. The standalone seed stores an
	// empty parent through its own insert and does not call CreateProject.
	p.Parent = strings.TrimSpace(p.Parent)
	if p.Parent == "" {
		p.Parent = ActiveOrganizationName()
	}
	if p.CreatedAt == "" {
		p.CreatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	res, err := s.db.Exec(
		`INSERT OR IGNORE INTO projects (id, display_name, state, labels_json, parent, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		p.ID, p.DisplayName, p.State, p.LabelsJSON, p.Parent, p.CreatedAt,
	)
	if err != nil {
		return Project{}, false, fmt.Errorf("create project: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Project{}, false, err
	}
	if n == 0 {
		return Project{}, false, nil
	}
	got, ok, err := s.GetProject(p.ID)
	if err != nil || !ok {
		return Project{}, false, err
	}
	return got, true, nil
}

// UpdateProjectDisplayName sets the project display name.
func (s *Store) UpdateProjectDisplayName(id, displayName string) (Project, bool, error) {
	return s.UpdateProject(id, displayName, "", true, false)
}

// UpdateProject patches displayName and/or labels on a project.
func (s *Store) UpdateProject(id, displayName, labelsJSON string, setDisplay, setLabels bool) (Project, bool, error) {
	if !setDisplay && !setLabels {
		return s.GetProject(id)
	}
	cur, ok, err := s.GetProject(id)
	if err != nil || !ok {
		return Project{}, ok, err
	}
	if !setDisplay {
		displayName = cur.DisplayName
	}
	if !setLabels {
		labelsJSON = cur.LabelsJSON
	}
	if labelsJSON == "" {
		labelsJSON = "{}"
	}
	res, err := s.db.Exec(
		`UPDATE projects SET display_name = ?, labels_json = ? WHERE id = ?`,
		displayName, labelsJSON, id,
	)
	if err != nil {
		return Project{}, false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Project{}, false, err
	}
	if n == 0 {
		return Project{}, false, nil
	}
	return s.GetProject(id)
}

// ErrIAMPolicyEtagMismatch is returned when setIamPolicy supplies a stale etag.
var ErrIAMPolicyEtagMismatch = errors.New("iam policy etag mismatch")

// PutIAMPolicyJSON stores (or replaces) the IAM policy for resource.
// A non-empty incoming etag must match the stored etag when the policy already
// exists. Updates rotate the stored etag so later writes must re-read first.
func (s *Store) PutIAMPolicyJSON(resource string, policy authz.Policy) error {
	if resource == "" {
		return fmt.Errorf("resource required")
	}
	existingRaw, exists, err := s.GetIAMPolicyJSON(resource)
	if err != nil {
		return err
	}
	if exists {
		var current authz.Policy
		if json.Unmarshal(existingRaw, &current) == nil &&
			current.Etag != "" && policy.Etag != "" && policy.Etag != current.Etag {
			return ErrIAMPolicyEtagMismatch
		}
		policy.Etag = newIAMPolicyEtag()
	} else if policy.Etag == "" {
		policy.Etag = newIAMPolicyEtag()
	}
	raw, err := json.Marshal(policy)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO iam_policies (resource, etag, policy_json) VALUES (?, ?, ?)
		 ON CONFLICT(resource) DO UPDATE SET etag = excluded.etag, policy_json = excluded.policy_json`,
		resource, policy.Etag, string(raw),
	)
	return err
}

func newIAMPolicyEtag() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("ACAB%d", time.Now().UnixNano())
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// CreateServiceAccount inserts a service account.
func (s *Store) CreateServiceAccount(sa ServiceAccount) error {
	if sa.ProjectID == "" || sa.Email == "" || sa.UniqueID == "" {
		return fmt.Errorf("project_id, email, and unique_id required")
	}
	if sa.CreatedAt == "" {
		sa.CreatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	disabled := 0
	if sa.Disabled {
		disabled = 1
	}
	_, err := s.db.Exec(
		`INSERT INTO service_accounts (project_id, email, unique_id, display_name, disabled, deleted_at, created_at)
		 VALUES (?, ?, ?, ?, ?, '', ?)`,
		sa.ProjectID, sa.Email, sa.UniqueID, sa.DisplayName, disabled, sa.CreatedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return ErrAlreadyExists
		}
		return err
	}
	return nil
}

// EnsureServiceAccount inserts the SA when missing (lab theatre for interservice minting).
// Existing rows are left unchanged. unique_id is generated when empty.
func (s *Store) EnsureServiceAccount(projectID, email, displayName string) error {
	projectID = strings.TrimSpace(projectID)
	email = strings.TrimSpace(email)
	if projectID == "" || email == "" {
		return fmt.Errorf("project_id and email required")
	}
	if _, ok, err := s.GetServiceAccount(email); err != nil {
		return err
	} else if ok {
		return nil
	}
	if displayName == "" {
		displayName = "lab service account"
	}
	var lastErr error
	for attempt := 0; attempt < 8; attempt++ {
		err := s.CreateServiceAccount(ServiceAccount{
			ProjectID:   projectID,
			Email:       email,
			UniqueID:    newLabServiceAccountUniqueID(),
			DisplayName: displayName,
		})
		if err == nil {
			return nil
		}
		if err != ErrAlreadyExists {
			return err
		}
		if _, ok, getErr := s.GetServiceAccount(email); getErr != nil {
			return getErr
		} else if ok {
			return nil
		}
		// unique_id collided with a different account. Try another id.
		lastErr = err
	}
	return fmt.Errorf("ensure service account: %w", lastErr)
}

var labSAUniqueSeq uint64

func newLabServiceAccountUniqueID() string {
	seq := atomic.AddUint64(&labSAUniqueSeq, 1)
	n := uint64(time.Now().UnixNano()) ^ (seq * 0x9E3779B97F4A7C15)
	n = n % 1_000_000_000_000_000_000
	if n == 0 {
		n = seq
	}
	return fmt.Sprintf("1%019d", n)
}

func scanServiceAccount(row interface {
	Scan(dest ...any) error
}) (ServiceAccount, error) {
	var sa ServiceAccount
	var disabled int
	err := row.Scan(&sa.ProjectID, &sa.Email, &sa.UniqueID, &sa.DisplayName, &disabled, &sa.DeletedAt, &sa.CreatedAt)
	if err != nil {
		return ServiceAccount{}, err
	}
	sa.Disabled = disabled != 0
	return sa, nil
}

const saSelectCols = `project_id, email, unique_id, display_name, disabled, deleted_at, created_at`

// GetServiceAccount loads an active (non-deleted) service account by email.
func (s *Store) GetServiceAccount(email string) (ServiceAccount, bool, error) {
	sa, err := scanServiceAccount(s.db.QueryRow(
		`SELECT `+saSelectCols+` FROM service_accounts WHERE email = ? AND deleted_at = ''`,
		email,
	))
	if err == sql.ErrNoRows {
		return ServiceAccount{}, false, nil
	}
	if err != nil {
		return ServiceAccount{}, false, err
	}
	return sa, true, nil
}

// GetServiceAccountInProject loads an active service account by project and email or unique id.
func (s *Store) GetServiceAccountInProject(projectID, emailOrID string) (ServiceAccount, bool, error) {
	sa, err := scanServiceAccount(s.db.QueryRow(
		`SELECT `+saSelectCols+` FROM service_accounts
		 WHERE project_id = ? AND deleted_at = '' AND (email = ? OR unique_id = ?)`,
		projectID, emailOrID, emailOrID,
	))
	if err == sql.ErrNoRows {
		return ServiceAccount{}, false, nil
	}
	if err != nil {
		return ServiceAccount{}, false, err
	}
	return sa, true, nil
}

// GetDeletedServiceAccountInProject loads a soft-deleted service account for undelete.
func (s *Store) GetDeletedServiceAccountInProject(projectID, emailOrID string) (ServiceAccount, bool, error) {
	sa, err := scanServiceAccount(s.db.QueryRow(
		`SELECT `+saSelectCols+` FROM service_accounts
		 WHERE project_id = ? AND deleted_at != '' AND (email = ? OR unique_id = ?)`,
		projectID, emailOrID, emailOrID,
	))
	if err == sql.ErrNoRows {
		return ServiceAccount{}, false, nil
	}
	if err != nil {
		return ServiceAccount{}, false, err
	}
	return sa, true, nil
}

// ListServiceAccounts returns active service accounts for a project.
func (s *Store) ListServiceAccounts(projectID string) ([]ServiceAccount, error) {
	rows, err := s.db.Query(
		`SELECT `+saSelectCols+` FROM service_accounts
		 WHERE project_id = ? AND deleted_at = '' ORDER BY email`,
		projectID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ServiceAccount
	for rows.Next() {
		sa, err := scanServiceAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sa)
	}
	return out, rows.Err()
}

// SetServiceAccountDisabled enables or disables a service account by email.
func (s *Store) SetServiceAccountDisabled(email string, disabled bool) (ServiceAccount, bool, error) {
	flag := 0
	if disabled {
		flag = 1
	}
	res, err := s.db.Exec(
		`UPDATE service_accounts SET disabled = ? WHERE email = ? AND deleted_at = ''`,
		flag, email,
	)
	if err != nil {
		return ServiceAccount{}, false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return ServiceAccount{}, false, err
	}
	if n == 0 {
		return ServiceAccount{}, false, nil
	}
	return s.GetServiceAccount(email)
}

// UpdateServiceAccountDisplayName patches the display name of a service account.
func (s *Store) UpdateServiceAccountDisplayName(email, displayName string) (ServiceAccount, bool, error) {
	res, err := s.db.Exec(
		`UPDATE service_accounts SET display_name = ? WHERE email = ? AND deleted_at = ''`,
		displayName, email,
	)
	if err != nil {
		return ServiceAccount{}, false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return ServiceAccount{}, false, err
	}
	if n == 0 {
		return ServiceAccount{}, false, nil
	}
	return s.GetServiceAccount(email)
}

// DeleteServiceAccount soft-deletes a service account (sets deleted_at). Keys are retained for undelete.
func (s *Store) DeleteServiceAccount(email string) (bool, error) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := s.db.Exec(
		`UPDATE service_accounts SET deleted_at = ? WHERE email = ? AND deleted_at = ''`,
		now, email,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// UndeleteServiceAccount clears deleted_at for a soft-deleted service account.
func (s *Store) UndeleteServiceAccount(email string) (ServiceAccount, bool, error) {
	res, err := s.db.Exec(
		`UPDATE service_accounts SET deleted_at = '' WHERE email = ? AND deleted_at != ''`,
		email,
	)
	if err != nil {
		return ServiceAccount{}, false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return ServiceAccount{}, false, err
	}
	if n == 0 {
		return ServiceAccount{}, false, nil
	}
	return s.GetServiceAccount(email)
}

// CreateServiceAccountKey inserts a sealed key row.
func (s *Store) CreateServiceAccountKey(key ServiceAccountKey) error {
	if key.Name == "" || key.SAEmail == "" || len(key.PrivateKeyData) == 0 {
		return fmt.Errorf("name, sa_email, and private_key_data required")
	}
	if key.KeyAlgorithm == "" {
		key.KeyAlgorithm = "KEY_ALG_RSA_2048"
	}
	if key.PrivateKeyType == "" {
		key.PrivateKeyType = "TYPE_GOOGLE_CREDENTIALS_FILE"
	}
	if key.CreatedAt == "" {
		key.CreatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	_, err := s.db.Exec(
		`INSERT INTO sa_keys (name, sa_email, key_algorithm, private_key_type, private_key_data, valid_after_time, valid_before_time, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		key.Name, key.SAEmail, key.KeyAlgorithm, key.PrivateKeyType, key.PrivateKeyData,
		key.ValidAfterTime, key.ValidBeforeTime, key.CreatedAt,
	)
	if err != nil {
		if isUniqueViolation(err) {
			return ErrAlreadyExists
		}
		return err
	}
	return nil
}

// GetServiceAccountKey loads a key by resource name.
func (s *Store) GetServiceAccountKey(name string) (ServiceAccountKey, bool, error) {
	var k ServiceAccountKey
	err := s.db.QueryRow(
		`SELECT name, sa_email, key_algorithm, private_key_type, private_key_data, valid_after_time, valid_before_time, created_at
		 FROM sa_keys WHERE name = ?`,
		name,
	).Scan(&k.Name, &k.SAEmail, &k.KeyAlgorithm, &k.PrivateKeyType, &k.PrivateKeyData, &k.ValidAfterTime, &k.ValidBeforeTime, &k.CreatedAt)
	if err == sql.ErrNoRows {
		return ServiceAccountKey{}, false, nil
	}
	if err != nil {
		return ServiceAccountKey{}, false, err
	}
	return k, true, nil
}

// ListServiceAccountKeys lists keys for a service account email.
func (s *Store) ListServiceAccountKeys(saEmail string) ([]ServiceAccountKey, error) {
	keys, _, err := s.ListServiceAccountKeysPage(saEmail, 0, "")
	return keys, err
}

// ListServiceAccountKeysPage lists keys with pageSize / pageToken pagination.
// pageToken is an integer offset. Empty nextPageToken means no further page.
func (s *Store) ListServiceAccountKeysPage(saEmail string, pageSize int, pageToken string) ([]ServiceAccountKey, string, error) {
	if pageSize <= 0 {
		pageSize = 100
	}
	if pageSize > 100 {
		pageSize = 100
	}
	offset := 0
	if pageToken != "" {
		n, err := strconv.Atoi(pageToken)
		if err != nil || n < 0 {
			return nil, "", fmt.Errorf("invalid pageToken")
		}
		offset = n
	}
	rows, err := s.db.Query(
		`SELECT name, sa_email, key_algorithm, private_key_type, private_key_data, valid_after_time, valid_before_time, created_at
		 FROM sa_keys WHERE sa_email = ? ORDER BY created_at LIMIT ? OFFSET ?`,
		saEmail, pageSize, offset,
	)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	var out []ServiceAccountKey
	for rows.Next() {
		var k ServiceAccountKey
		if err := rows.Scan(&k.Name, &k.SAEmail, &k.KeyAlgorithm, &k.PrivateKeyType, &k.PrivateKeyData, &k.ValidAfterTime, &k.ValidBeforeTime, &k.CreatedAt); err != nil {
			return nil, "", err
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) == pageSize {
		next = strconv.Itoa(offset + pageSize)
	}
	return out, next, nil
}

// DeleteServiceAccountKey removes a key by resource name.
func (s *Store) DeleteServiceAccountKey(name string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM sa_keys WHERE name = ?`, name)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// ListServiceUsage returns service usage rows for a project.
// When stateFilter is non-empty (ENABLED or DISABLED), only matching rows are returned.
func (s *Store) ListServiceUsage(projectID string, stateFilter string) ([]ServiceUsage, error) {
	stateFilter = strings.ToUpper(strings.TrimSpace(stateFilter))
	var (
		rows *sql.Rows
		err  error
	)
	if stateFilter == "" {
		rows, err = s.db.Query(
			`SELECT project_id, service_name, state FROM service_usage WHERE project_id = ? ORDER BY service_name`,
			projectID,
		)
	} else {
		if stateFilter != "ENABLED" && stateFilter != "DISABLED" {
			return nil, fmt.Errorf("state filter must be ENABLED or DISABLED")
		}
		rows, err = s.db.Query(
			`SELECT project_id, service_name, state FROM service_usage WHERE project_id = ? AND state = ? ORDER BY service_name`,
			projectID, stateFilter,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ServiceUsage
	for rows.Next() {
		var u ServiceUsage
		if err := rows.Scan(&u.ProjectID, &u.ServiceName, &u.State); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// BatchEnableServiceUsage enables multiple services atomically (all or nothing).
func (s *Store) BatchEnableServiceUsage(projectID string, serviceNames []string) error {
	if len(serviceNames) == 0 {
		return fmt.Errorf("serviceIds required")
	}
	if len(serviceNames) > 20 {
		return fmt.Errorf("at most 20 services per batchEnable")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, name := range serviceNames {
		name = strings.TrimSpace(name)
		if name == "" {
			return fmt.Errorf("empty service id")
		}
		if _, err := tx.Exec(
			`INSERT INTO service_usage (project_id, service_name, state) VALUES (?, ?, 'ENABLED')
			 ON CONFLICT(project_id, service_name) DO UPDATE SET state = 'ENABLED'`,
			projectID, name,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// BatchDisableServiceUsage disables multiple services atomically (all or nothing).
func (s *Store) BatchDisableServiceUsage(projectID string, serviceNames []string) error {
	if len(serviceNames) == 0 {
		return fmt.Errorf("serviceIds required")
	}
	if len(serviceNames) > 20 {
		return fmt.Errorf("at most 20 services per batchDisable")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, name := range serviceNames {
		name = strings.TrimSpace(name)
		if name == "" {
			return fmt.Errorf("empty service id")
		}
		if _, err := tx.Exec(
			`INSERT INTO service_usage (project_id, service_name, state) VALUES (?, ?, 'DISABLED')
			 ON CONFLICT(project_id, service_name) DO UPDATE SET state = 'DISABLED'`,
			projectID, name,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// BatchGetServiceUsage loads usage rows for the given service names (order preserved).
// Missing rows are returned as DISABLED.
func (s *Store) BatchGetServiceUsage(projectID string, serviceNames []string) ([]ServiceUsage, error) {
	if len(serviceNames) == 0 {
		return nil, fmt.Errorf("names required")
	}
	if len(serviceNames) > 30 {
		return nil, fmt.Errorf("at most 30 services per batchGet")
	}
	out := make([]ServiceUsage, 0, len(serviceNames))
	for _, name := range serviceNames {
		name = strings.TrimSpace(name)
		if name == "" {
			return nil, fmt.Errorf("empty service name")
		}
		u, ok, err := s.GetServiceUsage(projectID, name)
		if err != nil {
			return nil, err
		}
		if !ok {
			u = ServiceUsage{ProjectID: projectID, ServiceName: name, State: "DISABLED"}
		}
		out = append(out, u)
	}
	return out, nil
}

// GetServiceUsage loads one service usage row.
func (s *Store) GetServiceUsage(projectID, serviceName string) (ServiceUsage, bool, error) {
	var u ServiceUsage
	err := s.db.QueryRow(
		`SELECT project_id, service_name, state FROM service_usage WHERE project_id = ? AND service_name = ?`,
		projectID, serviceName,
	).Scan(&u.ProjectID, &u.ServiceName, &u.State)
	if err == sql.ErrNoRows {
		return ServiceUsage{}, false, nil
	}
	if err != nil {
		return ServiceUsage{}, false, err
	}
	return u, true, nil
}

// IsServiceEnabled reports whether the named API is ENABLED for the project.
// Missing rows are treated as not enabled.
func (s *Store) IsServiceEnabled(projectID, serviceName string) (bool, error) {
	u, ok, err := s.GetServiceUsage(projectID, serviceName)
	if err != nil {
		return false, err
	}
	return ok && u.State == "ENABLED", nil
}

// SetServiceUsageState sets ENABLED or DISABLED for a service, inserting if missing.
func (s *Store) SetServiceUsageState(projectID, serviceName, state string) error {
	state = strings.ToUpper(strings.TrimSpace(state))
	if state != "ENABLED" && state != "DISABLED" {
		return fmt.Errorf("state must be ENABLED or DISABLED")
	}
	_, err := s.db.Exec(
		`INSERT INTO service_usage (project_id, service_name, state) VALUES (?, ?, ?)
		 ON CONFLICT(project_id, service_name) DO UPDATE SET state = excluded.state`,
		projectID, serviceName, state,
	)
	return err
}

// ErrAlreadyExists is returned when a unique constraint is violated on insert.
var ErrAlreadyExists = fmt.Errorf("already exists")

// ErrServiceDisabled is returned when a call site requires an ENABLED service usage row.
var ErrServiceDisabled = fmt.Errorf("service is disabled")

func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint") || strings.Contains(msg, "constraint failed")
}
