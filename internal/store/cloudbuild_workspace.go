package store

import (
	"fmt"
	"os"
	"strings"
)

// CbWorkspaceDir returns the per-build workspace directory under the store data root.
func (s *Store) CbWorkspaceDir(buildID string) (string, error) {
	buildID = strings.TrimSpace(buildID)
	if buildID == "" {
		return "", fmt.Errorf("build id required")
	}
	if strings.ContainsAny(buildID, `/\:`) || strings.Contains(buildID, "..") {
		return "", fmt.Errorf("invalid build id")
	}
	return JoinUnderRoot(s.dataRoot, "cloudbuild", "workspaces", buildID)
}

// ResetCbWorkspace removes any previous workspace for buildID and creates a fresh directory.
func (s *Store) ResetCbWorkspace(buildID string) (string, error) {
	dir, err := s.CbWorkspaceDir(buildID)
	if err != nil {
		return "", err
	}
	if err := os.RemoveAll(dir); err != nil {
		return "", fmt.Errorf("reset build workspace: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create build workspace: %w", err)
	}
	return dir, nil
}

// RemoveCbWorkspace removes the per-build workspace directory.
func (s *Store) RemoveCbWorkspace(buildID string) error {
	dir, err := s.CbWorkspaceDir(buildID)
	if err != nil {
		return err
	}
	return os.RemoveAll(dir)
}

// CbLogObjectName returns the deterministic Cloud Storage object name for a build's logs.
// It follows Cloud Build's documented `${logs_bucket}/log-${build_id}.txt` layout.
func CbLogObjectName(buildID string) string {
	return "log-" + strings.TrimSpace(buildID) + ".txt"
}
