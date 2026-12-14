// Task deletion machinery (DeleteTask, the staged-file delete/rollback path and
// the committed-error wrapper). Extracted verbatim from server/manager.go during
// the onda 9 god-file split. Byte-exact move; see ARCHITECTURE.md section 2.

package server

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// DeleteTaskOptions controls cleanup of data stored outside the task's own
// exploration graph. All options default to false for backward compatibility.
type DeleteTaskOptions struct {
	DeleteAssets     bool `json:"delete_assets"`
	DeleteTraffic    bool `json:"delete_traffic"`
	DeleteFiles      bool `json:"delete_files"`
	DeleteFindings   bool `json:"delete_findings"`
	DeleteLLMRecords bool `json:"delete_llm_records"`
}

// DeleteTaskResult makes destructive cleanup auditable to API callers.
type DeleteTaskResult struct {
	Deleted           string `json:"deleted"`
	AssetsDeleted     int64  `json:"assets_deleted"`
	AssetsDetached    int64  `json:"assets_detached"`
	TrafficDeleted    int64  `json:"traffic_deleted"`
	FilesDeleted      bool   `json:"files_deleted"`
	FindingsDeleted   int64  `json:"findings_deleted"`
	LLMRecordsDeleted int64  `json:"llm_records_deleted"`
	CleanupWarning    string `json:"cleanup_warning,omitempty"`
}

// DeleteTask removes a task and optionally its related global data. Traffic has
// no task-id column, so related exchanges are resolved by exact hosts from the
// task's asset rows. Files are staged before the database operation; traffic is
// staged while PostgreSQL excludes asset/anchor writers. Both are restored on a
// database failure and purged only after its commit.
func (m *Manager) DeleteTask(id string, opts DeleteTaskOptions) (DeleteTaskResult, error) {
	result := DeleteTaskResult{Deleted: id}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return result, err
	}
	registered, err := m.pg.GetTask(n)
	if err != nil {
		return result, err
	}
	if registered == nil {
		m.forgetTask(id, n)
		return result, nil
	}

	var fileStage *taskFileDeleteStage
	if opts.DeleteFiles {
		fileStage, err = stageTaskFiles(m.dir, id, registered.ExplorationID)
		if err != nil {
			return result, err
		}
		result.FilesDeleted = fileStage.deleted
	}

	var trafficStage *traffic.HostDeleteStage
	var prepare func(pgdb.TaskDeletePreparation) error
	if opts.DeleteTraffic && m.traffic != nil {
		prepare = func(p pgdb.TaskDeletePreparation) error {
			if len(p.TrafficHosts) == 0 {
				return nil
			}
			trafficStage, err = m.traffic.StageDeleteHostsExact(p.TrafficHosts)
			if err != nil {
				return err
			}
			result.TrafficDeleted = trafficStage.Deleted()
			return nil
		}
	}

	dbResult, err := m.pg.DeleteTaskCascadePrepared(
		n, opts.DeleteAssets, opts.DeleteFindings, opts.DeleteLLMRecords, prepare,
	)
	if err != nil {
		return result, rollbackTaskDelete(err, trafficStage, fileStage)
	}
	result.AssetsDeleted = dbResult.AssetsDeleted
	result.AssetsDetached = dbResult.AssetsDetached
	result.FindingsDeleted = dbResult.FindingsDeleted
	result.LLMRecordsDeleted = dbResult.LLMRecordsDeleted

	// PostgreSQL is now authoritative: finalize the staged external deletion and
	// forget the live task even if a final purge reports an error. Such errors are
	// typed so the HTTP layer can still tear down the task runtime instead of
	// incorrectly reviving a task whose database row is already gone.
	var finalizeErrs []error
	if trafficStage != nil {
		if err := trafficStage.Commit(); err != nil {
			finalizeErrs = append(finalizeErrs, fmt.Errorf("finalize traffic deletion: %w", err))
		}
	}
	if fileStage != nil {
		if err := fileStage.commit(); err != nil {
			finalizeErrs = append(finalizeErrs, fmt.Errorf("finalize task file deletion: %w", err))
		}
	}
	m.forgetTask(id, n)
	if err := errors.Join(finalizeErrs...); err != nil {
		return result, &taskDeleteCommittedError{err: err}
	}
	return result, nil
}

// taskDeleteCommittedError means PostgreSQL deletion succeeded but purging one
// of the recoverable staging directories failed. The task must stay deleted.
type taskDeleteCommittedError struct{ err error }

func (e *taskDeleteCommittedError) Error() string {
	return "task deletion committed; external cleanup incomplete: " + e.err.Error()
}

func (e *taskDeleteCommittedError) Unwrap() error { return e.err }

func rollbackTaskDelete(cause error, trafficStage *traffic.HostDeleteStage, fileStage *taskFileDeleteStage) error {
	errs := []error{cause}
	// Reverse the preparation order. Both restorations are attempted even if the
	// first one fails, and errors.Join preserves the original PostgreSQL error.
	if trafficStage != nil {
		if err := trafficStage.Rollback(); err != nil {
			errs = append(errs, fmt.Errorf("restore traffic after task delete failure: %w", err))
		}
	}
	if fileStage != nil {
		if err := fileStage.rollback(); err != nil {
			errs = append(errs, fmt.Errorf("restore task files after task delete failure: %w", err))
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) forgetTask(id string, numericID int64) {
	m.mu.Lock()
	delete(m.tasks, id)
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			kept := make([]int64, 0, len(state.SourceTaskIDs))
			for _, sourceID := range state.SourceTaskIDs {
				if sourceID != numericID {
					kept = append(kept, sourceID)
				}
			}
			state.SourceTaskIDs = kept
		})
	}
	if m.active == id {
		m.active = ""
		for _, t := range m.tasks {
			m.active = t.ID
			break
		}
	}
	m.mu.Unlock()
}

type stagedTaskPath struct {
	source string
	staged string
}

type taskFileDeleteStage struct {
	stageDirs []string
	moves     []stagedTaskPath
	deleted   bool
	done      bool
}

// stageTaskFiles atomically renames the task workspace, its command-output spill
// directory and owned transcripts into staging directories next to their sources.
// These parents can be separate mounts (for example, a task workspace bind mount
// inside the Docker Desktop data volume). The trailing dash in the transcript
// prefix is significant: exploration 12 must not match exploration 123.
func stageTaskFiles(dataDir, taskID string, explorationID int64) (*taskFileDeleteStage, error) {
	stage := &taskFileDeleteStage{}
	var targets []string
	for _, dir := range []string{filepath.Join(dataDir, "tasks", taskID), agent.TaskSpillDir(dataDir, taskID)} {
		if _, err := os.Lstat(dir); err == nil {
			targets = append(targets, dir)
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}

	transcriptDir := filepath.Join(dataDir, "transcripts")
	entries, err := os.ReadDir(transcriptDir)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		entries = nil
	}
	prefix := fmt.Sprintf("exp%d-", explorationID)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) || (!entry.IsDir() && !strings.HasSuffix(name, ".jsonl")) {
			continue
		}
		targets = append(targets, filepath.Join(transcriptDir, name))
	}
	if len(targets) == 0 {
		stage.done = true
		return stage, nil
	}

	byParent := make(map[string]string)
	for _, source := range targets {
		parent := filepath.Dir(source)
		stageDir := byParent[parent]
		if stageDir == "" {
			stageDir, err = os.MkdirTemp(parent, ".delete-staging-"+taskID+"-")
			if err != nil {
				return nil, rollbackTaskDelete(fmt.Errorf("create task file stage in %s: %w", parent, err), nil, stage)
			}
			stage.stageDirs = append(stage.stageDirs, stageDir)
			byParent[parent] = stageDir
		}
		staged := filepath.Join(stageDir, filepath.Base(source))
		if err := os.Rename(source, staged); err != nil {
			cause := fmt.Errorf("stage task file %s: %w", source, err)
			return nil, rollbackTaskDelete(cause, nil, stage)
		}
		stage.moves = append(stage.moves, stagedTaskPath{source: source, staged: staged})
	}
	stage.deleted = true
	return stage, nil
}

func (s *taskFileDeleteStage) commit() error {
	if s == nil || s.done {
		return nil
	}
	s.done = true
	return s.removeStageDirs()
}

func (s *taskFileDeleteStage) removeStageDirs() error {
	var errs []error
	for _, dir := range s.stageDirs {
		if err := os.RemoveAll(dir); err != nil {
			errs = append(errs, fmt.Errorf("remove task file stage %s: %w", dir, err))
		}
	}
	return errors.Join(errs...)
}

func (s *taskFileDeleteStage) rollback() error {
	if s == nil || s.done {
		return nil
	}
	var errs []error
	for _, move := range slices.Backward(s.moves) {
		if _, err := os.Lstat(move.source); err == nil {
			errs = append(errs, fmt.Errorf("restore destination already exists: %s", move.source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("inspect restore destination %s: %w", move.source, err))
			continue
		}
		if err := os.MkdirAll(filepath.Dir(move.source), 0o755); err != nil {
			errs = append(errs, fmt.Errorf("create restore parent for %s: %w", move.source, err))
			continue
		}
		if err := os.Rename(move.staged, move.source); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", move.source, err))
		}
	}
	s.done = true
	if len(errs) == 0 {
		return s.removeStageDirs()
	}
	return errors.Join(errs...)
}

// deleteTaskFiles retains the standalone helper contract used by focused tests.
func deleteTaskFiles(dataDir, taskID string, explorationID int64) (bool, error) {
	stage, err := stageTaskFiles(dataDir, taskID, explorationID)
	if err != nil {
		return false, err
	}
	deleted := stage.deleted
	if err := stage.commit(); err != nil {
		return deleted, err
	}
	return deleted, nil
}

const taskFileStagePrefix = ".delete-staging-"

// taskFileStageID returns the task ID in the name of a directory stageTaskFiles
// creates: .delete-staging-<canonical task ID>-<decimal os.MkdirTemp suffix>.
func taskFileStageID(name string) (string, bool) {
	rest, ok := strings.CutPrefix(name, taskFileStagePrefix)
	if !ok {
		return "", false
	}
	id, suffix, ok := strings.Cut(rest, "-")
	if !ok || suffix == "" || strings.Trim(suffix, "0123456789") != "" {
		return "", false
	}
	if canonical, ok := canonicalTaskID(id); !ok || canonical != id {
		return "", false
	}
	return id, true
}

// taskFileStageEntryValid reports whether name can be an entry stageTaskFiles
// moved from parent for taskID: the task workspace or spill directory, or an
// exploration transcript (exp<N>-...).
func taskFileStageEntryValid(dataDir, parent, taskID, name string) bool {
	if parent != filepath.Join(dataDir, "transcripts") {
		return name == taskID
	}
	digits, _, ok := strings.Cut(strings.TrimPrefix(name, "exp"), "-")
	return strings.HasPrefix(name, "exp") && ok && digits != "" && strings.Trim(digits, "0123456789") == ""
}

// recoverTaskFileStages resolves the staging directories a task deletion leaves
// next to the files it moves when it does not finish: a crash between staging and
// the purge, or a failed rollback or purge. taskAlive reports whether the task is
// still in the database. The staging of a deleted task is removed. The staged
// entries of a live task move back when their original path is free; an entry
// whose path exists again, or an unexpected name, stays in the owner-only staging
// directory, which shareRunDirs does not share. Symlinks are never followed.
func recoverTaskFileStages(dataDir string, taskAlive func(int64) (bool, error)) error {
	var errs []error
	// Use one DB result per task across all three parents. A transient lookup
	// failure leaves the whole task staged for the next recovery pass.
	checks := make(map[int64]struct {
		alive bool
		err   error
	})
	// The parents stageTaskFiles stages in: the task workspace, the spill
	// directory (agent.TaskSpillDir) and the transcripts.
	parents := []string{
		filepath.Join(dataDir, "tasks"),
		filepath.Join(dataDir, "spill", "tasks"),
		filepath.Join(dataDir, "transcripts"),
	}
	for _, parent := range parents {
		entries, err := os.ReadDir(parent)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, entry := range entries {
			taskID, ok := taskFileStageID(entry.Name())
			if !ok || !entry.IsDir() {
				continue
			}
			stageDir := filepath.Join(parent, entry.Name())
			n, _ := strconv.ParseInt(taskID, 10, 64)
			check, ok := checks[n]
			if !ok {
				check.alive, check.err = taskAlive(n)
				checks[n] = check
			}
			if check.err != nil {
				errs = append(errs, fmt.Errorf("check task %s for %s: %w", taskID, stageDir, check.err))
				continue
			}
			if !check.alive {
				if err := os.RemoveAll(stageDir); err != nil {
					errs = append(errs, fmt.Errorf("remove task file stage %s: %w", stageDir, err))
				}
				continue
			}
			if err := restoreTaskFileStage(dataDir, parent, stageDir, taskID); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// restoreTaskFileStage moves the entries of stageDir back into parent, never over
// an existing path, and removes stageDir once it is empty.
func restoreTaskFileStage(dataDir, parent, stageDir, taskID string) error {
	staged, err := os.ReadDir(stageDir)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range staged {
		if !taskFileStageEntryValid(dataDir, parent, taskID, e.Name()) {
			errs = append(errs, fmt.Errorf("unexpected entry %q kept in task file stage %s", e.Name(), stageDir))
			continue
		}
		dest := filepath.Join(parent, e.Name())
		if _, err := os.Lstat(dest); err == nil {
			errs = append(errs, fmt.Errorf("restore destination already exists, kept in task file stage %s: %s", stageDir, dest))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("inspect restore destination %s: %w", dest, err))
			continue
		}
		if err := os.Rename(filepath.Join(stageDir, e.Name()), dest); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", dest, err))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return os.Remove(stageDir)
}
