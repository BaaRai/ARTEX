package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/ratecap"
)

// errRetestSourceTaskGone is returned by resolveRunCaps when a retest's snapshot
// recorded a source task but the live finding no longer links to one, i.e. the
// source task was deleted after the retest started. It is deliberately distinct
// from db.ErrTaskNotFound so a caller fails the turn closed rather than treat
// the retest as having no source to cap.
var errRetestSourceTaskGone = errors.New("retest source task is gone")

// retestSnapshotSourceTaskID reads the source task id the retest snapshot
// recorded at creation (jsonb_build_object('finding', to_jsonb(f), ...)). It
// survives the live finding's task_id being nulled by the source task's deletion
// (findings.task_id is ON DELETE SET NULL), so it tells a deleted source from a
// retest that never had one. The second return is false when the snapshot named
// no source task.
func retestSnapshotSourceTaskID(snapshot json.RawMessage) (int64, bool) {
	if len(snapshot) == 0 {
		return 0, false
	}
	var snap struct {
		Finding struct {
			TaskID *int64 `json:"task_id"`
		} `json:"finding"`
	}
	if err := json.Unmarshal(snapshot, &snap); err != nil {
		return 0, false
	}
	if snap.Finding.TaskID == nil || *snap.Finding.TaskID <= 0 {
		return 0, false
	}
	return *snap.Finding.TaskID, true
}

// ctf reports whether the task runs in ctf mode. The mode is fixed at creation.
func (t *Task) ctf() bool { return t != nil && t.TaskMode == db.TaskModeCTF }

// ctfTask is Task.ctf by task id, false for an unknown task.
func (m *Manager) ctfTask(taskID string) bool {
	if m == nil {
		return false
	}
	t, _ := m.Task(taskID)
	return t.ctf()
}

// runCaps resolves a task's enforced egress caps for the recording proxy. The
// third return reports whether the task is known: a known task with no cap set
// resolves to zero (off) caps, and an unknown task returns false so the proxy
// does not cache it as off (its caps are read once it is known). The resolver
// never turns a cap on for a task that did not ask for one.
func (m *Manager) runCaps(taskID string) (ratecap.RateCap, ratecap.MutationCap, bool) {
	var rc ratecap.RateCap
	var mc ratecap.MutationCap
	if m == nil {
		return rc, mc, false
	}
	// A retest runs under a "retest-<conv>" traffic id, not a known task, but it
	// is agent-triggered and must be paced like the run it retests. Its caps are
	// resolved from the source task where the traffic id is set (conversations.go,
	// via applyRetestTrafficCaps, which fails the turn closed if the source cannot
	// be read) and held in retestCaps, so the recording leg reads them here without
	// a hot-path DB read. An absent entry means no running retest under this id, so
	// it is unknown, not uncapped.
	if _, ok := parseRetestTaskID(taskID); ok {
		v, ok := m.retestCaps.Load(taskID)
		if !ok {
			return rc, mc, false
		}
		c := v.(retestRunCaps)
		return c.rate, c.mutation, true
	}
	t, ok := m.Task(taskID)
	if !ok || t == nil {
		return rc, mc, false // task not known: the recording proxy must not cache it as off
	}
	if t.RateCap != nil {
		rc = *t.RateCap
	}
	if t.MutationCap != nil {
		mc = *t.MutationCap
	}
	return rc, mc, true
}

// retestRunCaps is a running retest's caps, resolved from its source task at
// setup and held in Manager.retestCaps for the recording leg to read.
type retestRunCaps struct {
	rate     ratecap.RateCap
	mutation ratecap.MutationCap
}

// setRetestCaps records a running retest's caps under its traffic id
// ("retest-<conv>"), resolved from the source task where the retest's traffic id
// is set, so the recording leg reads them without a hot-path DB read. Off caps
// still record a known entry so the recorder does not treat the retest as
// unknown.
func (m *Manager) setRetestCaps(trafficID string, rate ratecap.RateCap, mutation ratecap.MutationCap) {
	if m == nil || trafficID == "" {
		return
	}
	m.retestCaps.Store(trafficID, retestRunCaps{rate: rate, mutation: mutation})
}

// clearRetestCaps drops a retest's caps entry. It is NOT called at turn end (see
// applyRetestTrafficCaps). Dropping the entry when the retest's conversation is
// deleted, after its shared browser lease is gone, is a tracked follow-up; until
// then the entry lives for the process.
func (m *Manager) clearRetestCaps(trafficID string) {
	if m == nil || trafficID == "" {
		return
	}
	m.retestCaps.Delete(trafficID)
}

// applyRetestTrafficCaps resolves a retest's caps from its source task and holds
// them under the retest traffic id for the recording leg's runCaps. It is called
// where the traffic id is set, so it runs on every turn and in every sandbox
// mode. It returns an error if the source caps cannot be read, so the caller
// fails the turn closed rather than let the retest run uncapped. A retest with no
// source task stores nothing.
//
// The entry is deliberately NOT cleared at turn end. A retest's shared browser
// can linger past the turn (up to the shared-browser lease idle) and send its
// first recording-leg request only then (a script timer in about:blank, for
// example); clearing the entry at turn end would leave that request with no
// cached enforcer to build from, so the lingering browser would run uncapped.
// Caps never change for a retest, and the entry is a few bytes, so it is kept.
func (m *Manager) applyRetestTrafficCaps(ctx context.Context, retestID string) error {
	rate, mut, found, err := m.resolveRunCaps(ctx, retestID)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	m.setRetestCaps(retestID, rate, mut)
	return nil
}

// resolveRunCaps reads a traffic id's enforced caps from the task record, for a
// normal task directly and for a "retest-<conv>" id from its source task. The
// third return is true when a source task was found and its caps read; false
// with a nil error means there is nothing to cap (a retest whose snapshot names
// no source task). A non-nil error means the caps could not be read and a caller
// that must cap has to fail closed rather than treat it as uncapped: a direct
// task id whose row is gone returns db.ErrTaskNotFound, and a retest whose
// snapshot named a source task that has since been deleted returns
// errRetestSourceTaskGone.
func (m *Manager) resolveRunCaps(ctx context.Context, trafficID string) (ratecap.RateCap, ratecap.MutationCap, bool, error) {
	var rc ratecap.RateCap
	var mc ratecap.MutationCap
	if m == nil || m.pg == nil {
		return rc, mc, false, fmt.Errorf("task store unavailable")
	}
	srcID := strings.TrimSpace(trafficID)
	if convID, ok := parseRetestTaskID(trafficID); ok {
		retest, err := m.pg.FindingRetestForConversation(ctx, convID)
		if err != nil {
			return rc, mc, false, fmt.Errorf("load retest %s: %w", trafficID, err)
		}
		if retest == nil {
			return rc, mc, false, fmt.Errorf("retest %s not found", trafficID)
		}
		finding, err := m.pg.GetFindingContext(ctx, retest.FindingID)
		if err != nil {
			return rc, mc, false, fmt.Errorf("load retest finding: %w", err)
		}
		if finding == nil || finding.TaskID == nil || *finding.TaskID <= 0 {
			// The live finding no longer names a source task. Tell a retest that
			// never had one (nothing to cap) from one whose source was deleted after
			// it started: the retest snapshot still records the source task even
			// after findings.task_id is nulled on delete. A deleted source fails the
			// turn closed (a distinct error, not db.ErrTaskNotFound) rather than run
			// the recording leg uncapped; a snapshot with no source caps nothing.
			if _, had := retestSnapshotSourceTaskID(retest.Snapshot); had {
				return rc, mc, false, fmt.Errorf("retest %s: %w", trafficID, errRetestSourceTaskGone)
			}
			return rc, mc, false, nil
		}
		srcID = strconv.FormatInt(*finding.TaskID, 10)
	}
	id, err := strconv.ParseInt(srcID, 10, 64)
	if err != nil || id <= 0 {
		return rc, mc, false, fmt.Errorf("invalid task id %q", srcID)
	}
	rate, mutation, err := m.pg.TaskCapsContext(ctx, id)
	if err != nil {
		return rc, mc, false, err
	}
	if rate != nil {
		rc = *rate
	}
	if mutation != nil {
		mc = *mutation
	}
	return rc, mc, true, nil
}
