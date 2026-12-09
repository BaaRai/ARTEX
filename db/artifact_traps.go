package db

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// ErrArtifactSHA256 is returned when a trap hash is not 32 bytes of hex.
var ErrArtifactSHA256 = errors.New("trap_sha256 must be a 64-character lowercase hex SHA-256")

const artifactSHA256Len = 64

// NormalizeArtifactSHA256 accepts 64 hex digits, optional sha256: prefix.
func NormalizeArtifactSHA256(s string) (string, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.ToLower(s), "sha256:")
	if len(s) != artifactSHA256Len {
		return "", ErrArtifactSHA256
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", ErrArtifactSHA256
	}
	return s, nil
}

// RecordArtifactTrap stores a task-scoped trap digest. inserted is false when
// this task already had that hash.
func (d *DB) RecordArtifactTrap(taskID int64, sha256 string, factID int64) (inserted bool, err error) {
	sha256, err = NormalizeArtifactSHA256(sha256)
	if err != nil {
		return false, err
	}
	if taskID <= 0 {
		return false, fmt.Errorf("task id is required")
	}
	var fact any
	if factID > 0 {
		fact = factID
	}
	var got string
	err = d.QueryRow(`
INSERT INTO task_artifact_traps (task_id, sha256, fact_id)
VALUES ($1, $2, $3)
ON CONFLICT (task_id, sha256) DO NOTHING
RETURNING sha256`, taskID, sha256, fact).Scan(&got)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return got != "", nil
}

// MatchingArtifactTrap returns the first trapped digest in hashes for this task.
func (d *DB) MatchingArtifactTrap(taskID int64, hashes []string) (string, error) {
	if taskID <= 0 || len(hashes) == 0 {
		return "", nil
	}
	norm := make([]string, 0, len(hashes))
	seen := map[string]bool{}
	for _, h := range hashes {
		n, err := NormalizeArtifactSHA256(h)
		if err != nil {
			continue
		}
		if seen[n] {
			continue
		}
		seen[n] = true
		norm = append(norm, n)
	}
	if len(norm) == 0 {
		return "", nil
	}
	var hit string
	err := d.QueryRow(`
SELECT sha256 FROM task_artifact_traps
WHERE task_id=$1 AND sha256 = ANY($2::text[])
LIMIT 1`, taskID, norm).Scan(&hit)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		return "", err
	}
	return hit, nil
}

func (s *ExplorationStore) RecordArtifactTrap(sha256 string, factID int64) (bool, error) {
	if s == nil || s.db == nil {
		return false, fmt.Errorf("exploration store is not initialized")
	}
	taskID, err := s.TaskID()
	if err != nil {
		return false, err
	}
	if taskID <= 0 {
		return false, fmt.Errorf("this exploration has no task")
	}
	return s.db.RecordArtifactTrap(taskID, sha256, factID)
}
