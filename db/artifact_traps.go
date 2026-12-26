package db

import (
	"context"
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

// RecordArtifactTrap commits a task-scoped digest and its initial pause together.
// Replaying a known digest preserves an operator's subsequent resume.
func (d *DB) RecordArtifactTrap(taskID int64, sha256 string, factID int64) (bool, error) {
	sha256, err := NormalizeArtifactSHA256(sha256)
	if err != nil {
		return false, err
	}
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var fact *int64
	if factID > 0 {
		fact = &factID
	}
	if err := lockTrapTask(tx, taskID, fact); err != nil {
		return false, err
	}
	inserted, err := recordArtifactTrapTx(tx, taskID, sha256, fact)
	if err != nil {
		return false, err
	}
	return inserted, tx.Commit()
}

// Lock the live task before either trap table, in the same order as archive
// compaction. A report that waited for compaction must leave the stub alone.
func lockTrapTask(tx *sql.Tx, taskID int64, fact *int64) error {
	var expID int64
	if err := tx.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, taskID).Scan(&expID); err != nil {
		return err
	}
	if fact == nil {
		return nil
	}
	var valid bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='fact')`, *fact, expID).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return fmt.Errorf("trap fact must belong to this task")
	}
	return nil
}

// The caller holds the task row lock, serializing initial pause with admission.
func recordArtifactTrapTx(tx *sql.Tx, taskID int64, sha256 string, fact *int64) (bool, error) {
	var got string
	err := tx.QueryRow(`
INSERT INTO task_artifact_traps (task_id, sha256, fact_id, fact_origin, report_origin)
VALUES ($1, $2, $3, TRUE, FALSE)
ON CONFLICT (task_id, sha256) DO NOTHING
RETURNING sha256`, taskID, sha256, fact).Scan(&got)
	if err == sql.ErrNoRows {
		_, err = tx.Exec(`
UPDATE task_artifact_traps
   SET fact_origin = TRUE,
       fact_id = COALESCE(fact_id, $3::bigint)
 WHERE task_id=$1 AND sha256=$2`, taskID, sha256, fact)
		return false, err
	}
	if err != nil {
		return false, err
	}
	_, err = tx.Exec(`UPDATE tasks SET paused=true, queued=false, queued_at=NULL,
paused_at=CASE WHEN paused THEN COALESCE(paused_at, now()) ELSE now() END
WHERE id=$1`, taskID)
	return true, err
}

// AddArtifactTrapFact atomically records the fact, blocked hash and task pause.
// A failed write leaves none of them behind; restart needs no callback replay.
func (s *ExplorationStore) AddArtifactTrapFact(payload map[string]any, origin string, anchors []int64, links ...NodeLink) (int64, bool, error) {
	sha, _ := payload["trap_sha256"].(string)
	sha, err := NormalizeArtifactSHA256(sha)
	if err != nil {
		return 0, false, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback()
	var taskID int64
	if err := tx.QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1 AND deleted_at IS NULL FOR UPDATE`, s.expID).Scan(&taskID); err != nil {
		return 0, false, err
	}
	id, err := s.addNodeTx(context.Background(), tx, KindFact, payload, 5, "confirmed", origin, anchors, links...)
	if err != nil {
		return 0, false, err
	}
	inserted, err := recordArtifactTrapTx(tx, taskID, sha, &id)
	if err != nil {
		return 0, false, err
	}
	return id, inserted, tx.Commit()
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

// TaskHasFactArtifactTrap reports an active pause, not the digest block that
// remains in force after the operator resumes the task.
func (d *DB) TaskHasFactArtifactTrap(taskID int64) (bool, error) {
	var exists bool
	err := d.QueryRow(`
SELECT EXISTS(
    SELECT 1 FROM task_artifact_traps a JOIN tasks t ON t.id=a.task_id
    WHERE t.id=$1 AND t.paused AND a.fact_origin
)`, taskID).Scan(&exists)
	return exists, err
}

// TaskHasAnyArtifactTrap reports whether Guard has a digest block to enforce
// for this task. Callers can skip expensive candidate-file inspection when no
// such state exists; the final lookup still rechecks any literal digests.
func (d *DB) TaskHasAnyArtifactTrap(taskID int64) (bool, error) {
	if taskID <= 0 {
		return false, nil
	}
	var exists bool
	err := d.QueryRow(`
SELECT EXISTS(
    SELECT 1 FROM task_artifact_traps
    WHERE task_id=$1
)`, taskID).Scan(&exists)
	return exists, err
}
