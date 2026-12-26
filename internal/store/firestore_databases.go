package store

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// FirestoreDatabase is persisted metadata for a Firestore database resource.
type FirestoreDatabase struct {
	Name                          string
	ProjectID                     string
	DatabaseID                    string
	UID                           string
	LocationID                    string
	Type                          string
	ConcurrencyMode               string
	AppEngineIntegrationMode      string
	PointInTimeRecoveryEnablement string
	Etag                          string
	CreateTime                    string
	UpdateTime                    string
}

const firestoreDatabasesTableDDL = `
CREATE TABLE IF NOT EXISTS firestore_databases (
  name TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  database_id TEXT NOT NULL,
  uid TEXT NOT NULL,
  location_id TEXT NOT NULL,
  type TEXT NOT NULL,
  concurrency_mode TEXT NOT NULL,
  app_engine_integration_mode TEXT NOT NULL,
  point_in_time_recovery_enablement TEXT NOT NULL,
  etag TEXT NOT NULL,
  create_time TEXT NOT NULL,
  update_time TEXT NOT NULL,
  UNIQUE (project_id, database_id)
);`

func (s *Store) ensureFirestoreDatabasesTable() error {
	if _, err := s.db.Exec(firestoreDatabasesTableDDL); err != nil {
		return fmt.Errorf("create firestore databases table: %w", err)
	}
	return nil
}

func firestoreDatabaseName(projectID, databaseID string) string {
	return "projects/" + projectID + "/databases/" + databaseID
}

func newFirestoreDatabaseRecord(projectID, databaseID, locationID string) FirestoreDatabase {
	locationID = strings.TrimSpace(locationID)
	if locationID == "" {
		locationID = "nam5"
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	name := firestoreDatabaseName(projectID, databaseID)
	return FirestoreDatabase{
		Name:                          name,
		ProjectID:                     projectID,
		DatabaseID:                    databaseID,
		UID:                           name,
		LocationID:                    locationID,
		Type:                          "FIRESTORE_NATIVE",
		ConcurrencyMode:               "OPTIMISTIC",
		AppEngineIntegrationMode:      "DISABLED",
		PointInTimeRecoveryEnablement: "POINT_IN_TIME_RECOVERY_DISABLED",
		Etag:                          "ACAB",
		CreateTime:                    now,
		UpdateTime:                    now,
	}
}

// EnsureFirestoreDatabase creates metadata for a database if absent and returns the stored row.
func (s *Store) EnsureFirestoreDatabase(projectID, databaseID string) (FirestoreDatabase, error) {
	db, _, err := s.ensureFirestoreDatabaseWithLocation(projectID, databaseID, "")
	return db, err
}

// CreateFirestoreDatabase creates metadata for a database and reports whether it was new.
func (s *Store) CreateFirestoreDatabase(projectID, databaseID, locationID string) (FirestoreDatabase, bool, error) {
	return s.ensureFirestoreDatabaseWithLocation(projectID, databaseID, locationID)
}

func (s *Store) ensureFirestoreDatabaseWithLocation(projectID, databaseID, locationID string) (FirestoreDatabase, bool, error) {
	if projectID == "" || databaseID == "" {
		return FirestoreDatabase{}, false, fmt.Errorf("firestore database requires project and database id")
	}
	if err := s.ensureFirestoreDatabasesTable(); err != nil {
		return FirestoreDatabase{}, false, err
	}
	existing, ok, err := s.GetFirestoreDatabase(projectID, databaseID)
	if err != nil {
		return FirestoreDatabase{}, false, err
	}
	if ok {
		return existing, false, nil
	}
	rec := newFirestoreDatabaseRecord(projectID, databaseID, locationID)
	res, err := s.db.Exec(
		`INSERT OR IGNORE INTO firestore_databases (
		   name, project_id, database_id, uid, location_id, type, concurrency_mode,
		   app_engine_integration_mode, point_in_time_recovery_enablement, etag, create_time, update_time
		 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.Name, rec.ProjectID, rec.DatabaseID, rec.UID, rec.LocationID, rec.Type,
		rec.ConcurrencyMode, rec.AppEngineIntegrationMode, rec.PointInTimeRecoveryEnablement,
		rec.Etag, rec.CreateTime, rec.UpdateTime,
	)
	if err != nil {
		return FirestoreDatabase{}, false, fmt.Errorf("create firestore database: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		existing, ok, err := s.GetFirestoreDatabase(projectID, databaseID)
		if err != nil {
			return FirestoreDatabase{}, false, err
		}
		if ok {
			return existing, false, nil
		}
		return rec, false, nil
	}
	return rec, true, nil
}

// GetFirestoreDatabase loads persisted metadata for one database.
func (s *Store) GetFirestoreDatabase(projectID, databaseID string) (FirestoreDatabase, bool, error) {
	if err := s.ensureFirestoreDatabasesTable(); err != nil {
		return FirestoreDatabase{}, false, err
	}
	var db FirestoreDatabase
	err := s.db.QueryRow(
		`SELECT name, project_id, database_id, uid, location_id, type, concurrency_mode,
		        app_engine_integration_mode, point_in_time_recovery_enablement, etag, create_time, update_time
		 FROM firestore_databases WHERE project_id = ? AND database_id = ?`,
		projectID, databaseID,
	).Scan(
		&db.Name, &db.ProjectID, &db.DatabaseID, &db.UID, &db.LocationID, &db.Type,
		&db.ConcurrencyMode, &db.AppEngineIntegrationMode, &db.PointInTimeRecoveryEnablement,
		&db.Etag, &db.CreateTime, &db.UpdateTime,
	)
	if err == sql.ErrNoRows {
		return FirestoreDatabase{}, false, nil
	}
	if err != nil {
		return FirestoreDatabase{}, false, fmt.Errorf("get firestore database: %w", err)
	}
	return db, true, nil
}

// ListFirestoreDatabases returns persisted database metadata for a project ordered by database id.
func (s *Store) ListFirestoreDatabases(projectID string) ([]FirestoreDatabase, error) {
	if err := s.ensureFirestoreDatabasesTable(); err != nil {
		return nil, err
	}
	rows, err := s.db.Query(
		`SELECT name, project_id, database_id, uid, location_id, type, concurrency_mode,
		        app_engine_integration_mode, point_in_time_recovery_enablement, etag, create_time, update_time
		 FROM firestore_databases WHERE project_id = ? ORDER BY database_id`,
		projectID,
	)
	if err != nil {
		return nil, fmt.Errorf("list firestore databases: %w", err)
	}
	defer rows.Close()
	var out []FirestoreDatabase
	for rows.Next() {
		var db FirestoreDatabase
		if err := rows.Scan(
			&db.Name, &db.ProjectID, &db.DatabaseID, &db.UID, &db.LocationID, &db.Type,
			&db.ConcurrencyMode, &db.AppEngineIntegrationMode, &db.PointInTimeRecoveryEnablement,
			&db.Etag, &db.CreateTime, &db.UpdateTime,
		); err != nil {
			return nil, err
		}
		out = append(out, db)
	}
	return out, rows.Err()
}
