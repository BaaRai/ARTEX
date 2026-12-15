package server

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Retention is the durable owner of the data-pruning policy (audit I3/I4):
// the weekly purge used to live only in a session automation, and a host
// reboot or a new ops machine dropped it silently. The job now runs in the
// panel itself, on its own ticker next to the scheduler, and the SQL mirrors
// what the automation did by hand on 2026-12-06:
//
//   - llm_records: rows older than ARTEX_RETENTION_LLM_DAYS (default 14),
//     bodies included — the TOAST bodies are gone with the rows, which is
//     where the 6GB actually lived. The recorder writes a row only with its
//     bodies, so a metadata-only filter never matched anything. Rows of a
//     live task (any status but done/timeout) survive, like its activity;
//     token metering stays in llm_usage, which this job does not touch;
//   - intercept_pending: decided rows (anything but 'pending') older than
//     ARTEX_RETENTION_INTERCEPT_DAYS (default 30);
//   - transcripts: conv-*.jsonl untouched for ARTEX_RETENTION_TRANSCRIPT_DAYS
//     (default 90) — an appended transcript refreshes mtime, so a live or
//     resumed conversation never loses its file;
//   - audit A2 (2026-12-07), the four tables that grew without a ceiling:
//     activity (ARTEX_RETENTION_ACTIVITY_DAYS, default 30),
//     conversation_activities (ARTEX_RETENTION_CONVERSATION_ACTIVITIES_DAYS,
//     default 30), decision_ledger (ARTEX_RETENTION_DECISION_LEDGER_DAYS,
//     default 180 — it is the money-trail, kept long) and
//     side_question_sessions (ARTEX_RETENTION_SIDE_QUESTION_DAYS, default 45,
//     counted from the session's last question) whose created_at only exists
//     since migration 0039 — old rows age from the deploy forward. Activity and
//     side-question pruning are
//     lifecycle-aware: rows whose task is still alive (any status but
//     done/timeout) survive however old they are, because they are working
//     memory (and prove_goal provenance) of a run that can resume;
//   - ANALYZE after the database prunes so the planner sees the new reality.
//
// Every knob accepts 0 to disable that source. The job runs once at boot and
// then every ARTEX_RETENTION_INTERVAL_HOURS (default 24); idempotent by
// construction — pruning the same window twice deletes nothing the second time.

type Retention struct {
	pg                       *db.DB
	transcriptsDir           string
	llmDays                  int
	interceptDays            int
	transcriptDays           int
	activityDays             int
	conversationActivityDays int
	decisionLedgerDays       int
	sideQuestionDays         int
	interval                 time.Duration
}

func envRetentionInt(name string, def int) int {
	if v := os.Getenv(name); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			return n
		}
		log.Printf("[retention] %s=%q invalid; using default %d", name, v, def)
	}
	return def
}

func newRetention(pg *db.DB, dataDir string) *Retention {
	return &Retention{
		pg:                       pg,
		transcriptsDir:           filepath.Join(dataDir, "transcripts"),
		llmDays:                  envRetentionInt("ARTEX_RETENTION_LLM_DAYS", 14),
		interceptDays:            envRetentionInt("ARTEX_RETENTION_INTERCEPT_DAYS", 30),
		transcriptDays:           envRetentionInt("ARTEX_RETENTION_TRANSCRIPT_DAYS", 90),
		activityDays:             envRetentionInt("ARTEX_RETENTION_ACTIVITY_DAYS", 30),
		conversationActivityDays: envRetentionInt("ARTEX_RETENTION_CONVERSATION_ACTIVITIES_DAYS", 30),
		decisionLedgerDays:       envRetentionInt("ARTEX_RETENTION_DECISION_LEDGER_DAYS", 180),
		sideQuestionDays:         envRetentionInt("ARTEX_RETENTION_SIDE_QUESTION_DAYS", 45),
		interval:                 time.Duration(envRetentionInt("ARTEX_RETENTION_INTERVAL_HOURS", 24)) * time.Hour,
	}
}

// Run prunes once at boot and then on every tick until ctx is done. Started
// once from Server init like the scheduler. The boot pass makes a fresh host
// (or one that was down across several windows) converge immediately instead
// of waiting a full interval; deletion is idempotent, so a double pass costs
// nothing. A zero interval keeps the boot prune and disables the ticker.
func (r *Retention) Run(ctx context.Context) {
	if r == nil || r.pg == nil {
		return
	}
	counts, err := r.PruneOnce(ctx)
	switch {
	case err != nil:
		log.Printf("[retention] boot prune failed: %v", err)
	default:
		log.Printf("[retention] boot prune: llm_records=%d intercept_pending=%d activity=%d conversation_activities=%d decision_ledger=%d side_question_sessions=%d transcripts=%d",
			counts["llm_records"], counts["intercept_pending"], counts["activity"], counts["conversation_activities"],
			counts["decision_ledger"], counts["side_question_sessions"], counts["transcripts"])
	}
	if r.interval <= 0 {
		return
	}
	t := time.NewTicker(r.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := r.PruneOnce(ctx); err != nil {
				log.Printf("[retention] prune failed: %v", err)
			}
		}
	}
}

// PruneOnce applies every enabled source and returns the deleted-row counts
// plus the transcript files removed. Errors abort the remaining sources (the
// next tick retries; deletion is idempotent).
func (r *Retention) PruneOnce(ctx context.Context) (map[string]int, error) {
	out := map[string]int{}
	// deletedSource tracks that a DELETE actually ran, independent of the count:
	// pgx can report RowsAffected = -1 ("unknown") on a large prune, and the
	// planner must not keep stale statistics just because the driver stayed
	// quiet about how many rows went.
	deletedSource := false
	if r.llmDays > 0 {
		// Lifecycle-aware like activity: a task that can still run keeps its calls.
		res, err := r.pg.ExecContext(ctx, `
DELETE FROM llm_records lr
WHERE lr.ts < NOW() - ($1 || ' days')::interval
  AND NOT EXISTS (
        SELECT 1 FROM tasks t
        WHERE t.id::text = lr.task_id AND t.status NOT IN ('done','timeout'))`, strconv.Itoa(r.llmDays))
		if err != nil {
			return out, fmt.Errorf("llm_records: %w", err)
		}
		out["llm_records"] = affected(res)
		deletedSource = true
	}
	if r.interceptDays > 0 {
		res, err := r.pg.ExecContext(ctx, `
DELETE FROM intercept_pending
WHERE status <> 'pending'
  AND created_at < NOW() - ($1 || ' days')::interval`, strconv.Itoa(r.interceptDays))
		if err != nil {
			return out, fmt.Errorf("intercept_pending: %w", err)
		}
		out["intercept_pending"] = affected(res)
		deletedSource = true
	}
	// Audit A2: the four tables that grew without a ceiling. Time-windowed on
	// created_at (side_question_sessions only got one in migration 0036).
	if r.activityDays > 0 {
		// Lifecycle-aware like side questions: prove_goal re-checks a fact's
		// provenance_activity_id, so a task that can still run keeps its rows.
		res, err := r.pg.ExecContext(ctx, `
DELETE FROM activity a
WHERE a.created_at < NOW() - ($1 || ' days')::interval
  AND NOT EXISTS (
        SELECT 1 FROM tasks t
        WHERE t.exploration_id = a.exploration_id AND t.status NOT IN ('done','timeout'))`, strconv.Itoa(r.activityDays))
		if err != nil {
			return out, fmt.Errorf("activity: %w", err)
		}
		out["activity"] = affected(res)
		deletedSource = true
	}
	if r.conversationActivityDays > 0 {
		res, err := r.pg.ExecContext(ctx, `
DELETE FROM conversation_activities
WHERE created_at < NOW() - ($1 || ' days')::interval`, strconv.Itoa(r.conversationActivityDays))
		if err != nil {
			return out, fmt.Errorf("conversation_activities: %w", err)
		}
		out["conversation_activities"] = affected(res)
		deletedSource = true
	}
	if r.decisionLedgerDays > 0 {
		res, err := r.pg.ExecContext(ctx, `
DELETE FROM decision_ledger
WHERE created_at < NOW() - ($1 || ' days')::interval`, strconv.Itoa(r.decisionLedgerDays))
		if err != nil {
			return out, fmt.Errorf("decision_ledger: %w", err)
		}
		out["decision_ledger"] = affected(res)
		deletedSource = true
	}
	if r.sideQuestionDays > 0 {
		// Lifecycle-aware: sessions of a task that can still run or resume
		// (status other than done/timeout, including paused) are working
		// memory and survive; task-less sessions and terminal-task sessions
		// age out from their last question (the snapshot upsert keeps
		// created_at). side_question_requests cascade with the session FK.
		res, err := r.pg.ExecContext(ctx, `
DELETE FROM side_question_sessions s
WHERE s.created_at < NOW() - ($1 || ' days')::interval
  AND NOT EXISTS (
        SELECT 1 FROM side_question_requests q
        WHERE q.session_key = s.session_key
          AND q.created_at >= NOW() - ($1 || ' days')::interval)
  AND (s.task_id IS NULL OR EXISTS (
        SELECT 1 FROM tasks t
        WHERE t.id = s.task_id AND t.status IN ('done','timeout')))`, strconv.Itoa(r.sideQuestionDays))
		if err != nil {
			return out, fmt.Errorf("side_question_sessions: %w", err)
		}
		out["side_question_sessions"] = affected(res)
		deletedSource = true
	}
	if r.transcriptDays > 0 {
		n, err := r.pruneTranscripts(time.Now().AddDate(0, 0, -r.transcriptDays))
		if err != nil {
			return out, fmt.Errorf("transcripts: %w", err)
		}
		out["transcripts"] = n
	}
	if deletedSource || out["llm_records"]+out["intercept_pending"] > 0 {
		for _, tbl := range []string{"llm_records", "intercept_pending", "activity", "conversation_activities", "decision_ledger", "side_question_sessions"} {
			if _, err := r.pg.ExecContext(ctx, `ANALYZE `+tbl); err != nil {
				log.Printf("[retention] ANALYZE %s failed: %v", tbl, err)
			}
		}
	}
	return out, nil
}

func (r *Retention) pruneTranscripts(cutoff time.Time) (int, error) {
	entries, err := os.ReadDir(r.transcriptsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	removed := 0
	for _, e := range entries {
		// Only conversation transcripts: the agents' exp<N>-*.jsonl live as long as
		// their task (resumeSession reloads exp<N>-main), however old the file.
		if e.IsDir() || !strings.HasPrefix(e.Name(), "conv-") || filepath.Ext(e.Name()) != ".jsonl" {
			continue
		}
		info, err := e.Info()
		if err != nil {
			// A file we cannot stat is skipped, but not silently: "fresh" and
			// "unknown age" must not look the same in the log.
			log.Printf("[retention] transcript %s not statable, kept: %v", e.Name(), err)
			continue
		}
		if info.ModTime().After(cutoff) {
			continue
		}
		if err := os.Remove(filepath.Join(r.transcriptsDir, e.Name())); err != nil {
			log.Printf("[retention] transcript %s not removable: %v", e.Name(), err)
			continue
		}
		removed++
	}
	return removed, nil
}

// affected reads the deleted-row count from a driver result (pgx may report
// -1 when the protocol omits it; treat that as "unknown, not zero-cost").
func affected(res interface{ RowsAffected() (int64, error) }) int {
	if n, err := res.RowsAffected(); err == nil && n >= 0 {
		return int(n)
	}
	return 0
}
