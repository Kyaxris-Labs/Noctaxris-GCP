package store

import (
	"database/sql"
	"errors"
	"fmt"
)

// GCSACLEntry is one Cloud Storage bucket or object ACL entry.
type GCSACLEntry struct {
	Entity string
	Role   string
}

var (
	// ErrGCSACLEntryExists indicates an insert for an entity that already has an ACL entry.
	ErrGCSACLEntryExists = errors.New("ACL entry already exists")
	// ErrGCSACLEntryNotFound indicates an update/delete for a missing ACL entry.
	ErrGCSACLEntryNotFound = errors.New("ACL entry not found")
	// ErrGCSACLBucketNotFound indicates the ACL's bucket does not exist.
	ErrGCSACLBucketNotFound = errors.New("bucket not found")
	// ErrGCSACLObjectNotFound indicates the ACL's object does not exist.
	ErrGCSACLObjectNotFound = errors.New("object not found")
)

const gcsACLSchema = `
CREATE TABLE IF NOT EXISTS gcs_acl_scopes (
  scope_kind TEXT NOT NULL,
  bucket TEXT NOT NULL,
  object TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (scope_kind, bucket, object)
);

CREATE TABLE IF NOT EXISTS gcs_bucket_acls (
  bucket TEXT NOT NULL,
  entity TEXT NOT NULL,
  role TEXT NOT NULL,
  PRIMARY KEY (bucket, entity)
);

CREATE TABLE IF NOT EXISTS gcs_object_acls (
  bucket TEXT NOT NULL,
  object TEXT NOT NULL,
  entity TEXT NOT NULL,
  role TEXT NOT NULL,
  PRIMARY KEY (bucket, object, entity)
);
`

func (s *Store) ensureGCSACLSchema() error {
	if _, err := s.db.Exec(gcsACLSchema); err != nil {
		return fmt.Errorf("migrate gcs acl: %w", err)
	}
	return nil
}

func (s *Store) withGCSACLTx(fn func(tx *sql.Tx) error) error {
	if err := s.ensureGCSACLSchema(); err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func defaultGCSACLEntries(projectID string) []GCSACLEntry {
	number := LabProjectNumber(projectID)
	return []GCSACLEntry{
		{Entity: "project-owners-" + number, Role: "OWNER"},
		{Entity: "project-editors-" + number, Role: "OWNER"},
		{Entity: "project-viewers-" + number, Role: "READER"},
	}
}

func ensureBucketACLScope(tx *sql.Tx, bucket string) error {
	var project string
	err := tx.QueryRow(`SELECT project_id FROM buckets WHERE name = ?`, bucket).Scan(&project)
	if err == sql.ErrNoRows {
		return ErrGCSACLBucketNotFound
	}
	if err != nil {
		return err
	}
	var exists int
	if err := tx.QueryRow(
		`SELECT COUNT(1) FROM gcs_acl_scopes WHERE scope_kind = 'bucket' AND bucket = ? AND object = ''`,
		bucket,
	).Scan(&exists); err != nil {
		return err
	}
	if exists > 0 {
		return nil
	}
	if _, err := tx.Exec(
		`INSERT INTO gcs_acl_scopes (scope_kind, bucket, object) VALUES ('bucket', ?, '')`,
		bucket,
	); err != nil {
		return err
	}
	for _, entry := range defaultGCSACLEntries(project) {
		if _, err := tx.Exec(
			`INSERT INTO gcs_bucket_acls (bucket, entity, role) VALUES (?, ?, ?)`,
			bucket, entry.Entity, entry.Role,
		); err != nil {
			return err
		}
	}
	return nil
}

func ensureObjectACLScope(tx *sql.Tx, bucket, object string) error {
	var project string
	err := tx.QueryRow(`SELECT project_id FROM buckets WHERE name = ?`, bucket).Scan(&project)
	if err == sql.ErrNoRows {
		return ErrGCSACLBucketNotFound
	}
	if err != nil {
		return err
	}
	var one int
	err = tx.QueryRow(
		`SELECT 1 FROM objects WHERE bucket = ? AND name = ? LIMIT 1`,
		bucket, object,
	).Scan(&one)
	if err == sql.ErrNoRows {
		return ErrGCSACLObjectNotFound
	}
	if err != nil {
		return err
	}
	var exists int
	if err := tx.QueryRow(
		`SELECT COUNT(1) FROM gcs_acl_scopes WHERE scope_kind = 'object' AND bucket = ? AND object = ?`,
		bucket, object,
	).Scan(&exists); err != nil {
		return err
	}
	if exists > 0 {
		return nil
	}
	if _, err := tx.Exec(
		`INSERT INTO gcs_acl_scopes (scope_kind, bucket, object) VALUES ('object', ?, ?)`,
		bucket, object,
	); err != nil {
		return err
	}
	for _, entry := range defaultGCSACLEntries(project) {
		if _, err := tx.Exec(
			`INSERT INTO gcs_object_acls (bucket, object, entity, role) VALUES (?, ?, ?, ?)`,
			bucket, object, entry.Entity, entry.Role,
		); err != nil {
			return err
		}
	}
	return nil
}

// EnsureBucketACLDefaults seeds the deterministic default project ACL entries for a bucket.
func (s *Store) EnsureBucketACLDefaults(bucket string) error {
	return s.withGCSACLTx(func(tx *sql.Tx) error {
		return ensureBucketACLScope(tx, bucket)
	})
}

// EnsureObjectACLDefaults seeds the deterministic default project ACL entries for an object.
func (s *Store) EnsureObjectACLDefaults(bucket, object string) error {
	return s.withGCSACLTx(func(tx *sql.Tx) error {
		return ensureObjectACLScope(tx, bucket, object)
	})
}

// ListBucketACLEntries returns bucket ACL entries ordered by entity.
func (s *Store) ListBucketACLEntries(bucket string) ([]GCSACLEntry, error) {
	entries := make([]GCSACLEntry, 0, 3)
	err := s.withGCSACLTx(func(tx *sql.Tx) error {
		if err := ensureBucketACLScope(tx, bucket); err != nil {
			return err
		}
		rows, err := tx.Query(
			`SELECT entity, role FROM gcs_bucket_acls WHERE bucket = ? ORDER BY entity`,
			bucket,
		)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var entry GCSACLEntry
			if err := rows.Scan(&entry.Entity, &entry.Role); err != nil {
				return err
			}
			entries = append(entries, entry)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}

// GetBucketACLEntry returns one bucket ACL role.
func (s *Store) GetBucketACLEntry(bucket, entity string) (string, bool, error) {
	var role string
	found := false
	err := s.withGCSACLTx(func(tx *sql.Tx) error {
		if err := ensureBucketACLScope(tx, bucket); err != nil {
			return err
		}
		err := tx.QueryRow(
			`SELECT role FROM gcs_bucket_acls WHERE bucket = ? AND entity = ?`,
			bucket, entity,
		).Scan(&role)
		if err == sql.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		return nil
	})
	if err != nil {
		return "", false, err
	}
	return role, found, nil
}

// InsertBucketACLEntry adds a bucket ACL entry, failing if the entity already exists.
func (s *Store) InsertBucketACLEntry(bucket, entity, role string) error {
	return s.withGCSACLTx(func(tx *sql.Tx) error {
		if err := ensureBucketACLScope(tx, bucket); err != nil {
			return err
		}
		var one int
		err := tx.QueryRow(
			`SELECT 1 FROM gcs_bucket_acls WHERE bucket = ? AND entity = ? LIMIT 1`,
			bucket, entity,
		).Scan(&one)
		if err == nil {
			return ErrGCSACLEntryExists
		}
		if err != sql.ErrNoRows {
			return err
		}
		_, err = tx.Exec(
			`INSERT INTO gcs_bucket_acls (bucket, entity, role) VALUES (?, ?, ?)`,
			bucket, entity, role,
		)
		return err
	})
}

// SetBucketACLEntry updates an existing bucket ACL entry. Returns false when the entity is missing.
func (s *Store) SetBucketACLEntry(bucket, entity, role string) (bool, error) {
	updated := false
	err := s.withGCSACLTx(func(tx *sql.Tx) error {
		if err := ensureBucketACLScope(tx, bucket); err != nil {
			return err
		}
		res, err := tx.Exec(
			`UPDATE gcs_bucket_acls SET role = ? WHERE bucket = ? AND entity = ?`,
			role, bucket, entity,
		)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		updated = n > 0
		return nil
	})
	if err != nil {
		return false, err
	}
	return updated, nil
}

// DeleteBucketACLEntry removes a bucket ACL entry. Returns false when the entity is missing.
func (s *Store) DeleteBucketACLEntry(bucket, entity string) (bool, error) {
	deleted := false
	err := s.withGCSACLTx(func(tx *sql.Tx) error {
		if err := ensureBucketACLScope(tx, bucket); err != nil {
			return err
		}
		res, err := tx.Exec(
			`DELETE FROM gcs_bucket_acls WHERE bucket = ? AND entity = ?`,
			bucket, entity,
		)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		deleted = n > 0
		return nil
	})
	if err != nil {
		return false, err
	}
	return deleted, nil
}

// ListObjectACLEntries returns object ACL entries ordered by entity.
func (s *Store) ListObjectACLEntries(bucket, object string) ([]GCSACLEntry, error) {
	entries := make([]GCSACLEntry, 0, 3)
	err := s.withGCSACLTx(func(tx *sql.Tx) error {
		if err := ensureObjectACLScope(tx, bucket, object); err != nil {
			return err
		}
		rows, err := tx.Query(
			`SELECT entity, role FROM gcs_object_acls WHERE bucket = ? AND object = ? ORDER BY entity`,
			bucket, object,
		)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var entry GCSACLEntry
			if err := rows.Scan(&entry.Entity, &entry.Role); err != nil {
				return err
			}
			entries = append(entries, entry)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}

// GetObjectACLEntry returns one object ACL role.
func (s *Store) GetObjectACLEntry(bucket, object, entity string) (string, bool, error) {
	var role string
	found := false
	err := s.withGCSACLTx(func(tx *sql.Tx) error {
		if err := ensureObjectACLScope(tx, bucket, object); err != nil {
			return err
		}
		err := tx.QueryRow(
			`SELECT role FROM gcs_object_acls WHERE bucket = ? AND object = ? AND entity = ?`,
			bucket, object, entity,
		).Scan(&role)
		if err == sql.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		return nil
	})
	if err != nil {
		return "", false, err
	}
	return role, found, nil
}

// InsertObjectACLEntry adds an object ACL entry, failing if the entity already exists.
func (s *Store) InsertObjectACLEntry(bucket, object, entity, role string) error {
	return s.withGCSACLTx(func(tx *sql.Tx) error {
		if err := ensureObjectACLScope(tx, bucket, object); err != nil {
			return err
		}
		var one int
		err := tx.QueryRow(
			`SELECT 1 FROM gcs_object_acls WHERE bucket = ? AND object = ? AND entity = ? LIMIT 1`,
			bucket, object, entity,
		).Scan(&one)
		if err == nil {
			return ErrGCSACLEntryExists
		}
		if err != sql.ErrNoRows {
			return err
		}
		_, err = tx.Exec(
			`INSERT INTO gcs_object_acls (bucket, object, entity, role) VALUES (?, ?, ?, ?)`,
			bucket, object, entity, role,
		)
		return err
	})
}

// SetObjectACLEntry updates an existing object ACL entry. Returns false when the entity is missing.
func (s *Store) SetObjectACLEntry(bucket, object, entity, role string) (bool, error) {
	updated := false
	err := s.withGCSACLTx(func(tx *sql.Tx) error {
		if err := ensureObjectACLScope(tx, bucket, object); err != nil {
			return err
		}
		res, err := tx.Exec(
			`UPDATE gcs_object_acls SET role = ? WHERE bucket = ? AND object = ? AND entity = ?`,
			role, bucket, object, entity,
		)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		updated = n > 0
		return nil
	})
	if err != nil {
		return false, err
	}
	return updated, nil
}

// DeleteObjectACLEntry removes an object ACL entry. Returns false when the entity is missing.
func (s *Store) DeleteObjectACLEntry(bucket, object, entity string) (bool, error) {
	deleted := false
	err := s.withGCSACLTx(func(tx *sql.Tx) error {
		if err := ensureObjectACLScope(tx, bucket, object); err != nil {
			return err
		}
		res, err := tx.Exec(
			`DELETE FROM gcs_object_acls WHERE bucket = ? AND object = ? AND entity = ?`,
			bucket, object, entity,
		)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		deleted = n > 0
		return nil
	})
	if err != nil {
		return false, err
	}
	return deleted, nil
}

func (s *Store) deleteGCSACLsForBucket(bucket string) error {
	return s.withGCSACLTx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM gcs_bucket_acls WHERE bucket = ?`, bucket); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM gcs_object_acls WHERE bucket = ?`, bucket); err != nil {
			return err
		}
		_, err := tx.Exec(`DELETE FROM gcs_acl_scopes WHERE bucket = ?`, bucket)
		return err
	})
}

func (s *Store) cleanupGCSObjectACLsIfGone(bucket, object string) error {
	return s.withGCSACLTx(func(tx *sql.Tx) error {
		var count int
		if err := tx.QueryRow(
			`SELECT COUNT(1) FROM objects WHERE bucket = ? AND name = ?`,
			bucket, object,
		).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			return nil
		}
		if _, err := tx.Exec(
			`DELETE FROM gcs_object_acls WHERE bucket = ? AND object = ?`,
			bucket, object,
		); err != nil {
			return err
		}
		_, err := tx.Exec(
			`DELETE FROM gcs_acl_scopes WHERE scope_kind = 'object' AND bucket = ? AND object = ?`,
			bucket, object,
		)
		return err
	})
}
