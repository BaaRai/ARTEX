package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Activity timestamps deliberately do not participate: an empty model response
// is not a graph change and cannot reset the recovery allowance.
type PlanningSnapshot struct {
	OpenGoals   int    `json:"open_goals"`
	Ready       int    `json:"ready"`
	Running     int    `json:"running"`
	Done        int    `json:"done"`
	Fingerprint string `json:"fingerprint"`
}

func (s *ExplorationStore) PlanningSnapshot(ctx context.Context) (PlanningSnapshot, error) {
	var out PlanningSnapshot
	err := s.db.QueryRowContext(ctx, `SELECT
        count(*) FILTER(WHERE kind='goal' AND state='open'),
        count(*) FILTER(WHERE kind='intent' AND state='open' AND `+intentReadySQL+`),
        count(*) FILTER(WHERE kind='intent' AND state='running'),
        count(*) FILTER(WHERE kind='intent' AND state='done'),
        md5(COALESCE(string_agg(id::text||':'||kind||':'||state||':'||md5(payload::text)||':'||COALESCE(blocked_reason,''),'|' ORDER BY id),'')
          ||COALESCE((SELECT goal||description||COALESCE(active_llm_profile_id::text,'')||llm_chain_revision::text FROM tasks WHERE exploration_id=$1),'')
          ||COALESCE((SELECT jsonb_agg(to_jsonb(c) ORDER BY c.id)::text FROM task_constraints c WHERE exploration_id=$1),'')
 ||COALESCE((SELECT jsonb_agg(jsonb_build_array(c.id,c.domain,c.username,md5(c.password),c.source,c.note) ORDER BY c.id)::text FROM task_credentials c JOIN tasks t ON t.id=c.task_id WHERE t.exploration_id=$1),''))
        FROM exploration_nodes WHERE exploration_id=$1 AND kind IN ('goal','intent','fact','finding','hint')`, s.expID).
		Scan(&out.OpenGoals, &out.Ready, &out.Running, &out.Done, &out.Fingerprint)
	return out, err
}

type PlanningProgress struct {
	State       string     `json:"state"`
	Reason      string     `json:"reason"`
	Fingerprint string     `json:"fingerprint"`
	Failures    int        `json:"failures"`
	NextCheck   *time.Time `json:"next_check,omitempty"`
}

func (s *ExplorationStore) PlanningProgress(ctx context.Context) (PlanningProgress, error) {
	var out PlanningProgress
	err := s.db.QueryRowContext(ctx, `SELECT state,reason,fingerprint,failures,next_check_at FROM planner_progress WHERE exploration_id=$1`, s.expID).
		Scan(&out.State, &out.Reason, &out.Fingerprint, &out.Failures, &out.NextCheck)
	if err == sql.ErrNoRows {
		err = nil
	}
	return out, err
}
func (s *ExplorationStore) ResetPlanningProgress(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM planner_progress WHERE exploration_id=$1`, s.expID)
	return err
}
func (s *ExplorationStore) SavePlanningProgress(ctx context.Context, snapshot PlanningSnapshot, state, reason string, next *time.Time) error {
	if state != "active" && state != "waiting" && state != "stalled" && state != "needs_attention" && state != "retrying" {
		return fmt.Errorf("invalid planning progress state")
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO planner_progress(exploration_id,state,reason,fingerprint,failures,next_check_at)
        VALUES($1,$2,$3,$4,CASE WHEN $2 IN ('stalled','needs_attention') THEN 1 ELSE 0 END,$5)
        ON CONFLICT(exploration_id) DO UPDATE SET state=EXCLUDED.state,reason=EXCLUDED.reason,fingerprint=EXCLUDED.fingerprint,
        failures=CASE WHEN EXCLUDED.state IN ('stalled','needs_attention') THEN
           CASE WHEN planner_progress.fingerprint=EXCLUDED.fingerprint THEN planner_progress.failures+1 ELSE 1 END ELSE 0 END,
        next_check_at=EXCLUDED.next_check_at,updated_at=now()`, s.expID, state, reason, snapshot.Fingerprint, next)
	if err != nil {
		return err
	}
	// At most three failed recovery cycles for unchanged input. Only actual new
	// graph input or an explicit Resume resets this circuit; never mark done.
	_, err = s.db.ExecContext(ctx, `UPDATE planner_progress SET state='needs_attention',next_check_at=NULL WHERE exploration_id=$1 AND state='stalled' AND failures>=3`, s.expID)
	return err
}
func (s *ExplorationStore) PlanningAllowed(ctx context.Context, now time.Time) (bool, error) {
	p, err := s.PlanningProgress(ctx)
	if err != nil {
		return false, err
	}
	if p.State == "" || p.State == "active" {
		return true, nil
	}
	snap, err := s.PlanningSnapshot(ctx)
	if err != nil {
		return false, err
	}
	if snap.Fingerprint != p.Fingerprint || snap.Ready > 0 || snap.Running > 0 {
		return true, nil
	}
	return p.NextCheck != nil && !now.Before(*p.NextCheck), nil
}

// A wait declaration must cite real, same-task prerequisites. Prose alone never
// constitutes a wait, and exhausted work is not a prerequisite or completion.
// This checks the existence of the blocker; its relevance is still a planning
// judgment, so waiting is periodically reconsidered even without graph changes.
func (s *ExplorationStore) ValidatePlanningWait(ctx context.Context, ids []int64, reason string, now time.Time) (time.Time, error) {
	if strings.TrimSpace(reason) == "" || len(ids) == 0 || len(ids) > 32 {
		return time.Time{}, fmt.Errorf("waiting needs a reason and 1..32 prerequisite node IDs")
	}
	next := now.Add(10 * time.Minute)
	seen := map[int64]bool{}
	for _, id := range ids {
		if id <= 0 || seen[id] {
			return time.Time{}, fmt.Errorf("invalid or duplicate prerequisite %d", id)
		}
		seen[id] = true
		var kind, state, blocked string
		var raw []byte
		err := s.db.QueryRowContext(ctx, `SELECT kind,state,COALESCE(blocked_reason,''),payload FROM exploration_nodes WHERE exploration_id=$1 AND id=$2`, s.expID, id).Scan(&kind, &state, &blocked, &raw)
		if err != nil {
			return time.Time{}, fmt.Errorf("prerequisite %d not available in this task: %w", id, err)
		}
		var p struct {
			NotBefore     string          `json:"not_before"`
			NotBeforeUnix json.RawMessage `json:"not_before_unix"`
			Outcome       string          `json:"outcome"`
			Revisit       string          `json:"revisit_condition"`
			Evidence      string          `json:"evidence"`
		}
		if err = json.Unmarshal(raw, &p); err != nil {
			return time.Time{}, fmt.Errorf("invalid prerequisite metadata for %d", id)
		}
		switch {
		case kind == KindIntent && state == "paused":
			// A human/work-control pause may not be bypassed by a duplicate.
		case kind == KindIntent && state == "blocked" && strings.TrimSpace(blocked) != "":
		case kind == KindIntent && state == "open":
			due, err := time.Parse(time.RFC3339Nano, p.NotBefore)
			sec, e := json.Number(string(p.NotBeforeUnix)).Int64()
			expected := due.Unix()
			if due.Nanosecond() != 0 {
				expected++
			}
			if err != nil || e != nil || sec != expected || !time.Unix(sec, 0).After(now) {
				return time.Time{}, fmt.Errorf("intent %d is not valid future work", id)
			}
			if d := time.Unix(sec, 0); d.Before(next) {
				next = d
			}
		case kind == KindFact && state == "confirmed" && p.Outcome == "blocked" && strings.TrimSpace(p.Revisit) != "" && strings.TrimSpace(p.Evidence) != "":
		default:
			return time.Time{}, fmt.Errorf("node %d is not a scheduled, paused, or evidenced blocked prerequisite", id)
		}
	}
	return next, nil
}
