package agent

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/norma/transcript"
)

// The NOA budget gate (noaBudgetProvider, see noa_budget.go) refuses a request
// when the protected context plus the request exceeds the context window. That
// refusal is DETERMINISTIC: re-running the same session with its existing
// transcript fails identically (same history, same window), so without recovery
// the intent stays blocked in an endless manual rerun loop — with zero provider
// spend every time. The fix is to restart that one session fresh while keeping
// everything it learned on disk as evidence.
//
// The marker-file protocol below does that across Execute() calls without
// changing any signature or adding shared state:
//
//   - markNoaOverflow  — Execute calls it right after a run fails with
//     ErrNoaBudget (before the intent is marked blocked);
//   - clearNoaOverflow — the NEXT Execute for the same intent calls it before
//     resume loads the transcript; if the marker exists it archives the
//     session's on-disk state and returns true, so resume starts from scratch.
//
// State involved, all under the per-task work dir / transcript store:
//
//	<workDir>/noa/<sessionID>.noa-budget-exceeded   marker file
//	<storeDir>/<sessionID>.jsonl                    main transcript (→ .jsonl.noa-overflow-<unixnano>)
//	<storeDir>/<sessionID>/                         sidechain records (derived cache)
//	<workDir>/noa/<sessionID>/                       noa archive state.json + exports
//
// Only the main transcript is worth keeping long-term; the other two are
// rebuilt by the fresh run (the engine also persists facts/assets separately,
// so nothing the intent produced is lost).

const (
	noaMarkerSuffix   = ".noa-budget-exceeded" // overflow marker, in <workDir>/noa/
	noaOverflowSuffix = ".noa-overflow-"       // archived main transcripts, per overflow event
)

// keepMostOverflows caps churn: at most this many overflow archives are kept
// per session (the newest ones, which is where the freshest evidence sits).
const keepMostOverflows = 2

// markNoaOverflow records that this session's last run died on the NOA budget
// gate, so the next run archives the bloated state before resuming. Best-effort:
// a disk error just means the next rerun hits the same deterministic wall again
// (status quo), never worse.
func markNoaOverflow(workDir, sessionID string) {
	dir := filepath.Join(workDir, "noa")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(dir, sessionID+noaMarkerSuffix), []byte(time.Now().UTC().Format(time.RFC3339)), 0o644)
}

// clearNoaOverflow consumes the overflow marker. When present it archives the
// session's state and returns true (the caller must log the fresh restart);
// with no marker it returns false and touches nothing. tx may be nil (nothing
// to archive beyond the noa state dir + marker). A rename failure keeps ALL
// state (marker included) so the next rerun retries instead of losing evidence.
func clearNoaOverflow(workDir string, tx *transcript.Store, sessionID string) bool {
	marker := filepath.Join(workDir, "noa", sessionID+noaMarkerSuffix)
	if _, err := os.Stat(marker); errors.Is(err, os.ErrNotExist) {
		return false
	}
	if tx != nil {
		main := tx.MainPath(sessionID)
		if _, err := os.Stat(main); err == nil {
			// MainPath already ends in .jsonl; strip it before splicing in the suffix.
			base := strings.TrimSuffix(filepath.Base(main), ".jsonl")
			dst := filepath.Join(filepath.Dir(main), base+".jsonl"+noaOverflowSuffix+strconv.FormatInt(time.Now().UnixNano(), 10))
			if err := os.Rename(main, dst); err != nil {
				return false
			}
			pruneOldOverflows(filepath.Dir(main), base+".jsonl"+noaOverflowSuffix)
			_ = os.RemoveAll(filepath.Join(filepath.Dir(main), sessionID)) // sidechain records
		}
	}
	_ = os.RemoveAll(filepath.Join(workDir, "noa", sessionID)) // noa archive state
	_ = os.Remove(marker)
	return true
}

// pruneOldOverflows caps churn: trims the session's overflow archives down to
// at most keepMostOverflows, newest first (numeric unixnano suffixes sort
// chronologically). The archive just created by the caller is included in the
// count, so the total on disk never exceeds keepMostOverflows.
func pruneOldOverflows(dir, prefix string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var names []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), prefix) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names) // ascending: oldest unixnano first
	for _, n := range names[:max(0, len(names)-keepMostOverflows)] {
		_ = os.Remove(filepath.Join(dir, n))
	}
}
