package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"

	_ "modernc.org/sqlite"
)

// Store is the SQLite-backed lab state store.
type Store struct {
	db       *sql.DB
	master   MasterKey
	dataRoot string
}

// Open opens or creates state.db under dataRoot and runs migrations.
func Open(dataRoot string, master MasterKey) (*Store, error) {
	if err := os.MkdirAll(dataRoot, 0o700); err != nil {
		return nil, fmt.Errorf("create data root: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(dataRoot, "gcs"), 0o700); err != nil {
		return nil, fmt.Errorf("create gcs root: %w", err)
	}
	dbPath := filepath.Join(dataRoot, "state.db")
	dsn := "file:" + filepath.ToSlash(dbPath) + "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// Serialize writers across request handlers and Eventarc delivery goroutines.
	db.SetMaxOpenConns(1)
	s := &Store{db: db, master: master, dataRoot: dataRoot}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate() error {
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("apply schema: %w", err)
	}
	// Apply service schemas before ensureDataColumns ALTERs that target those tables.
	if err := s.migrateAnalytics(); err != nil {
		return err
	}
	if err := s.migrateArtifactCloudbuild(); err != nil {
		return err
	}
	if err := s.migrateAppEngineCRM(); err != nil {
		return err
	}
	if err := s.migrateWorkflowsSpanner(); err != nil {
		return err
	}
	if err := s.migrateDNSDataflow(); err != nil {
		return err
	}
	if err := s.migrateComputeEngine(); err != nil {
		return err
	}
	if err := s.migrateBigtableMemorystore(); err != nil {
		return err
	}
	if err := s.migrateSecurity(); err != nil {
		return err
	}
	if err := s.migrateFilestore(); err != nil {
		return err
	}
	if err := s.migrateCloudSQL(); err != nil {
		return err
	}
	if err := s.migrateManagedKafka(); err != nil {
		return err
	}
	if err := s.migrateWIF(); err != nil {
		return err
	}
	if err := s.migrateIAMRoles(); err != nil {
		return err
	}
	if err := s.migrateCRMTags(); err != nil {
		return err
	}
	if err := s.migrateGKEEdge(); err != nil {
		return err
	}
	if err := s.migrateCloudAudit(); err != nil {
		return err
	}
	if err := s.migrateSecurityCenter(); err != nil {
		return err
	}
	if err := s.migrateOrgPolicy(); err != nil {
		return err
	}
	if err := s.MigrateAccessContextManager(); err != nil {
		return err
	}
	if err := s.migrateLoggingRouting(); err != nil {
		return err
	}
	if err := s.migrateLabExtras(); err != nil {
		return err
	}
	if err := s.ensureDataColumns(); err != nil {
		return err
	}
	var n int
	err := s.db.QueryRow(`SELECT COUNT(1) FROM schema_version`).Scan(&n)
	if err != nil {
		return err
	}
	if n == 0 {
		if _, err := s.db.Exec(`INSERT INTO schema_version (version) VALUES (?)`, schemaVersion); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ensureDataColumns() error {
	alters := []string{
		`ALTER TABLE buckets ADD COLUMN labels_json TEXT NOT NULL DEFAULT '{}'`,
		`ALTER TABLE buckets ADD COLUMN metageneration INTEGER NOT NULL DEFAULT 1`,
		`ALTER TABLE buckets ADD COLUMN updated_at TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE buckets ADD COLUMN versioning_enabled INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE objects ADD COLUMN metadata_json TEXT NOT NULL DEFAULT '{}'`,
		`ALTER TABLE objects ADD COLUMN cache_control TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE objects ADD COLUMN content_disposition TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE objects ADD COLUMN content_encoding TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE objects ADD COLUMN content_language TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE objects ADD COLUMN metageneration INTEGER NOT NULL DEFAULT 1`,
		`ALTER TABLE pubsub_topics ADD COLUMN labels_json TEXT NOT NULL DEFAULT '{}'`,
		`ALTER TABLE pubsub_subscriptions ADD COLUMN push_endpoint TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE pubsub_subscriptions ADD COLUMN labels_json TEXT NOT NULL DEFAULT '{}'`,
		`ALTER TABLE pubsub_subscriptions ADD COLUMN filter TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE pubsub_subscriptions ADD COLUMN dead_letter_topic TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE pubsub_subscriptions ADD COLUMN max_delivery_attempts INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE pubsub_subscriptions ADD COLUMN enable_exactly_once_delivery INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE pubsub_subscriptions ADD COLUMN oidc_service_account_email TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE pubsub_subscriptions ADD COLUMN oidc_audience TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE pubsub_messages ADD COLUMN delivery_attempts INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE secrets ADD COLUMN labels_json TEXT NOT NULL DEFAULT '{}'`,
		`ALTER TABLE secrets ADD COLUMN annotations_json TEXT NOT NULL DEFAULT '{}'`,
		`ALTER TABLE secrets ADD COLUMN replication_json TEXT NOT NULL DEFAULT '{}'`,
		`ALTER TABLE secrets ADD COLUMN cmek_kms_key_name TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE secrets ADD COLUMN rotation_period TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE secrets ADD COLUMN next_rotation_time TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE secrets ADD COLUMN topics_json TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE secret_versions ADD COLUMN destroy_time TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE run_services ADD COLUMN traffic_json TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE run_services ADD COLUMN container_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE run_services ADD COLUMN nested_host TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE run_services ADD COLUMN nested_port INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE run_services ADD COLUMN invoker_iam_disabled INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE scheduler_jobs ADD COLUMN oidc_audience TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE scheduler_jobs ADD COLUMN next_run_time TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE scheduler_jobs ADD COLUMN description TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE scheduler_jobs ADD COLUMN retry_config_json TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE scheduler_jobs ADD COLUMN attempt_deadline TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE cloud_tasks_queues ADD COLUMN rate_limits_json TEXT NOT NULL DEFAULT '{}'`,
		`ALTER TABLE cloud_tasks_queues ADD COLUMN retry_config_json TEXT NOT NULL DEFAULT '{}'`,
		`ALTER TABLE cloud_tasks_queues ADD COLUMN app_engine_routing_override_json TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE cloud_tasks ADD COLUMN app_engine_http_request_json TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE cloud_tasks ADD COLUMN response_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE service_accounts ADD COLUMN deleted_at TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE kms_keys ADD COLUMN labels_json TEXT NOT NULL DEFAULT '{}'`,
		`ALTER TABLE projects ADD COLUMN labels_json TEXT NOT NULL DEFAULT '{}'`,
		`ALTER TABLE spanner_databases ADD COLUMN ddl_statements_json TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE appengine_services ADD COLUMN split_json TEXT NOT NULL DEFAULT '{}'`,
		`ALTER TABLE appengine_services ADD COLUMN shard_by TEXT NOT NULL DEFAULT 'UNSPECIFIED'`,
		`ALTER TABLE appengine_services ADD COLUMN migrate_traffic INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE eventarc_triggers ADD COLUMN service_account TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE wif_providers ADD COLUMN allowed_audiences_json TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE wif_providers ADD COLUMN attribute_condition TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE gce_instances ADD COLUMN numeric_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE lb_backend_services ADD COLUMN security_policy TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE log_sinks ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE projects ADD COLUMN seed_name TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE projects ADD COLUMN seed_access_token TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE projects ADD COLUMN seed_sa_email TEXT NOT NULL DEFAULT ''`,
	}
	for _, stmt := range alters {
		if _, err := s.db.Exec(stmt); err != nil {
			// SQLite duplicate-column errors are expected on fresh schemas.
			if !strings.Contains(err.Error(), "duplicate column") {
				return fmt.Errorf("migrate column: %w", err)
			}
		}
	}
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS gcs_upload_sessions (
  upload_id TEXT PRIMARY KEY,
  bucket TEXT NOT NULL,
  name TEXT NOT NULL,
  content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
  created_at TEXT NOT NULL
)`); err != nil {
		return fmt.Errorf("migrate upload sessions: %w", err)
	}
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS pubsub_snapshots (
  name TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  topic TEXT NOT NULL,
  subscription TEXT NOT NULL DEFAULT '',
  labels_json TEXT NOT NULL DEFAULT '{}',
  expire_time TEXT NOT NULL,
  created_at TEXT NOT NULL
)`); err != nil {
		return fmt.Errorf("migrate pubsub snapshots: %w", err)
	}
	registryTables := []string{
		`CREATE TABLE IF NOT EXISTS ar_registry_blobs (
  digest TEXT PRIMARY KEY,
  data BLOB NOT NULL,
  size_bytes INTEGER NOT NULL,
  created_at TEXT NOT NULL
)`,
		`CREATE TABLE IF NOT EXISTS ar_registry_manifests (
  name TEXT NOT NULL,
  reference TEXT NOT NULL,
  digest TEXT NOT NULL,
  media_type TEXT NOT NULL DEFAULT 'application/vnd.docker.distribution.manifest.v2+json',
  data BLOB NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (name, reference)
)`,
		`CREATE TABLE IF NOT EXISTS ar_registry_blob_links (
  digest TEXT NOT NULL,
  image_name TEXT NOT NULL,
  PRIMARY KEY (digest, image_name)
)`,
	}
	for _, stmt := range registryTables {
		if _, err := s.db.Exec(stmt); err != nil {
			return fmt.Errorf("migrate artifact registry v2 tables: %w", err)
		}
	}
	if err := s.migrateProjectParent(); err != nil {
		return err
	}
	if _, err := s.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS projects_seed_name_uidx ON projects(seed_name) WHERE seed_name <> ''`); err != nil {
		return fmt.Errorf("migrate project seed name index: %w", err)
	}
	return nil
}

// migrateProjectParent adds projects.parent and backfills rows that predate the column.
// A later startup sees a duplicate column and leaves empty parents alone.
func (s *Store) migrateProjectParent() error {
	_, err := s.db.Exec(`ALTER TABLE projects ADD COLUMN parent TEXT NOT NULL DEFAULT ''`)
	if err != nil {
		if strings.Contains(err.Error(), "duplicate column") {
			return nil
		}
		return fmt.Errorf("migrate projects.parent: %w", err)
	}
	if _, err := s.db.Exec(
		`UPDATE projects SET parent = ? WHERE parent = ''`,
		ActiveOrganizationName(),
	); err != nil {
		return fmt.Errorf("backfill projects.parent: %w", err)
	}
	return nil
}

// Close releases the database handle.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Ping verifies the SQLite connection is usable (readiness).
func (s *Store) Ping() error {
	if s == nil || s.db == nil {
		return fmt.Errorf("store is closed")
	}
	if err := s.db.Ping(); err != nil {
		return fmt.Errorf("sqlite ping: %w", err)
	}
	return nil
}

// DataRoot returns the configured data directory.
func (s *Store) DataRoot() string { return s.dataRoot }

// Seal encrypts plaintext with the store master key.
func (s *Store) Seal(plaintext []byte) ([]byte, error) {
	return Seal(s.master, plaintext)
}

// Unseal decrypts ciphertext with the store master key.
func (s *Store) Unseal(ciphertext []byte) ([]byte, error) {
	return Unseal(s.master, ciphertext)
}

// LabSeedServiceNames is the Service Usage set enabled on the default project
// and on a standalone project. EnsureRoot and the standalone seed both call it.
func LabSeedServiceNames() []string {
	return []string{
		"cloudresourcemanager.googleapis.com",
		"iam.googleapis.com",
		"serviceusage.googleapis.com",
		"storage.googleapis.com",
		"pubsub.googleapis.com",
		"secretmanager.googleapis.com",
		"firestore.googleapis.com",
		"cloudkms.googleapis.com",
		"logging.googleapis.com",
		"run.googleapis.com",
		"cloudfunctions.googleapis.com",
		"cloudscheduler.googleapis.com",
		"cloudtasks.googleapis.com",
		"bigquery.googleapis.com",
		"identitytoolkit.googleapis.com",
		"monitoring.googleapis.com",
		"datastore.googleapis.com",
		"eventarc.googleapis.com",
		"appengine.googleapis.com",
		"artifactregistry.googleapis.com",
		"cloudbuild.googleapis.com",
		"workflows.googleapis.com",
		"spanner.googleapis.com",
		"dns.googleapis.com",
		"dataflow.googleapis.com",
		"compute.googleapis.com",
		"bigtableadmin.googleapis.com",
		"redis.googleapis.com",
		"sqladmin.googleapis.com",
		"certificatemanager.googleapis.com",
		"file.googleapis.com",
		"aiplatform.googleapis.com",
		"container.googleapis.com",
		"managedkafka.googleapis.com",
		"containeranalysis.googleapis.com",
		"binaryauthorization.googleapis.com",
		"cloudasset.googleapis.com",
		"securitycenter.googleapis.com",
		"orgpolicy.googleapis.com",
		"accesscontextmanager.googleapis.com",
	}
}

func enableLabSeedServices(tx *sql.Tx, projectID string) error {
	for _, svc := range LabSeedServiceNames() {
		if _, err := tx.Exec(
			`INSERT OR IGNORE INTO service_usage (project_id, service_name, state) VALUES (?, ?, 'ENABLED')`,
			projectID, svc,
		); err != nil {
			return fmt.Errorf("seed service usage %s: %w", svc, err)
		}
	}
	return nil
}

// EnsureRoot seeds the default project and binds root SA as roles/owner on the project.
// Root access tokens are held in process memory from config (not persisted).
// Optional displayName overrides the root SA label; empty uses "Noctaxris-GCP root".
func (s *Store) EnsureRoot(projectID, rootSAEmail string, displayName ...string) error {
	if projectID == "" {
		return fmt.Errorf("project id required")
	}
	if rootSAEmail == "" {
		return fmt.Errorf("root service account required")
	}
	rootDisplay := config.RootSADisplayNameProduct
	if len(displayName) > 0 && strings.TrimSpace(displayName[0]) != "" {
		rootDisplay = displayName[0]
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(
		`INSERT OR IGNORE INTO projects (id, display_name, state, created_at, parent) VALUES (?, ?, 'ACTIVE', ?, ?)`,
		projectID, projectID, now, ActiveOrganizationName(),
	); err != nil {
		return fmt.Errorf("seed project: %w", err)
	}
	if _, err := tx.Exec(
		`UPDATE projects SET parent = ? WHERE id = ?`,
		ActiveOrganizationName(), projectID,
	); err != nil {
		return fmt.Errorf("seed project parent: %w", err)
	}

	uniqueID := fmt.Sprintf("1%019d", time.Now().UnixNano()%1_000_000_000_000_000_000)
	if _, err := tx.Exec(
		`INSERT OR IGNORE INTO service_accounts (project_id, email, unique_id, display_name, disabled, created_at)
		 VALUES (?, ?, ?, ?, 0, ?)`,
		projectID, rootSAEmail, uniqueID, rootDisplay, now,
	); err != nil {
		return fmt.Errorf("seed root service account: %w", err)
	}

	resource := "projects/" + projectID
	pol := authz.Policy{
		Bindings: []authz.Binding{{
			Role:    "roles/owner",
			Members: []string{"serviceAccount:" + rootSAEmail},
		}},
		Etag: "ACAB",
	}
	raw, err := json.Marshal(pol)
	if err != nil {
		return err
	}
	var existing string
	qerr := tx.QueryRow(`SELECT policy_json FROM iam_policies WHERE resource = ?`, resource).Scan(&existing)
	if qerr == sql.ErrNoRows {
		if _, err := tx.Exec(
			`INSERT INTO iam_policies (resource, etag, policy_json) VALUES (?, ?, ?)`,
			resource, pol.Etag, string(raw),
		); err != nil {
			return fmt.Errorf("seed iam policy: %w", err)
		}
	} else if qerr != nil {
		return qerr
	}

	if err := enableLabSeedServices(tx, projectID); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return err
	}
	if err := s.EnsureDefaultLogRouting(projectID); err != nil {
		return err
	}
	// Lab org is outside the project seed transaction so concurrent
	// schema work can own the organizations table without fighting this tx.
	return s.EnsureLabOrganization()
}

// LookupAccessToken resolves a token hash to a principal when not expired.
func (s *Store) LookupAccessToken(tokenHash string, now time.Time) (principalEmail string, ok bool, err error) {
	var email, expiresAt string
	err = s.db.QueryRow(
		`SELECT principal_email, expires_at FROM access_tokens WHERE token_hash = ?`,
		tokenHash,
	).Scan(&email, &expiresAt)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	exp, err := time.Parse(time.RFC3339Nano, expiresAt)
	if err != nil {
		exp, err = time.Parse(time.RFC3339, expiresAt)
		if err != nil {
			return "", false, fmt.Errorf("parse token expiry: %w", err)
		}
	}
	if !now.Before(exp) {
		return "", false, nil
	}
	return email, true, nil
}

// GetIAMPolicyJSON returns the stored IAM policy document for resource.
func (s *Store) GetIAMPolicyJSON(resource string) ([]byte, bool, error) {
	var raw string
	err := s.db.QueryRow(`SELECT policy_json FROM iam_policies WHERE resource = ?`, resource).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return []byte(raw), true, nil
}

// PutAccessToken registers a hashed bearer token for principalEmail until expiresAt.
func (s *Store) PutAccessToken(tokenHash, principalEmail string, expiresAt time.Time) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.Exec(
		`INSERT OR REPLACE INTO access_tokens (token_hash, principal_email, expires_at, created_at) VALUES (?, ?, ?, ?)`,
		tokenHash, principalEmail, expiresAt.UTC().Format(time.RFC3339Nano), now,
	)
	return err
}
