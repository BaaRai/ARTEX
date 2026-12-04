package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// The agent path of detection engineering (issue 89): a run with path 'agent' is driven by a `detector`
// conversation instead of the engine's worker. Everything here is keyed by the conversation, never by a run or a
// finding id that a tool argument could carry (rule 4 of the epic). The run row, its rules, its query accounting
// and its recovery are the ones of finding_detections.go; this file adds the conversation-keyed reads and writes
// and the lifecycle of the conversation turn.

var (
	// ErrDetectionConversationRefused is returned by CreateConversation for the detector's key.
	ErrDetectionConversationRefused = errors.New("a detection conversation exists only with a run: start one from the finding details")
	// ErrDetectionResultRecorded is returned when a run already holds a different result.
	ErrDetectionResultRecorded = errors.New("this detection run already has a saved result; a run saves exactly one")
	// ErrDetectionNoRun is returned when a conversation has no agent-path detection run (it was never started
	// from a finding, or the run was deleted).
	ErrDetectionNoRun = errors.New("this conversation is not associated with a detection run; start one from the finding details")
)

// FindingDetectionForConversation returns the agent-path run of a conversation together with its snapshot, or nil
// when the conversation has none (a tombstone is none). A run of the engine path never has a conversation.
func (d *DB) FindingDetectionForConversation(ctx context.Context, conversationID int64) (*FindingDetection, json.RawMessage, error) {
	var snap []byte
	r, err := scanDetection(d.QueryRowContext(ctx, `SELECT `+detectionListCols+`, snapshot FROM finding_detections
		WHERE conversation_id=$1 AND path='agent' AND deleted_at IS NULL`, conversationID), &snap)
	if err != nil || r == nil {
		return nil, nil, err
	}
	return r, snap, nil
}

// StartAgentDetection moves a pending agent-path run to running when the first turn of its conversation starts. It
// reports whether it changed the run: false means the run was stopped, finished or started already.
func (d *DB) StartAgentDetection(ctx context.Context, id int64) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE finding_detections
		SET status='running', started_at=COALESCE(started_at, now()), attempts=attempts+1
		WHERE id=$1 AND path='agent' AND status='pending'`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// FailPendingDetectionForConversation seals an unfinished agent-path run of a conversation when the runner could
// not even load it: the run id is unknown on that path, so the conversation id is the only handle. Without it a
// transient read error leaves the run pending, every later start is answered with that run, and only a restart
// clears it. The reason is a fixed sentence chosen by the caller.
func (d *DB) FailPendingDetectionForConversation(conversationID int64, reason string) error {
	_, err := d.Exec(`UPDATE finding_detections SET status='failed', end_code='load_error', error=$2, finished_at=now()
		WHERE conversation_id=$1 AND path='agent' AND status IN ('pending','running')`, conversationID, reason)
	return err
}

// agentRunID resolves the run of a conversation for a write.
func (d *DB) agentRunID(ctx context.Context, conversationID int64) (int64, error) {
	var id int64
	err := d.QueryRowContext(ctx, `SELECT id FROM finding_detections
		WHERE conversation_id=$1 AND path='agent' AND deleted_at IS NULL`, conversationID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrDetectionNoRun
	}
	return id, err
}

// RecordAgentDetectionRule records one rule for the run of the conversation. Like RecordDetectionRule, which it
// calls, it refuses a run that is not running and takes the finding from the run: no argument names a finding or a
// run, so a conversation can write only into its own run.
func (d *DB) RecordAgentDetectionRule(ctx context.Context, conversationID int64, in DetectionRuleInput) (int64, error) {
	id, err := d.agentRunID(ctx, conversationID)
	if err != nil {
		return 0, err
	}
	return d.RecordDetectionRule(ctx, id, in)
}

// RecordAgentDetectionResult stages the Markdown summary of the run of the conversation. A run saves one result:
// the identical text again is a no-op, a different text is refused. The overall outcome is not written here; the
// server computes it from the saved rules when the turn ends (FinishAgentDetection).
func (d *DB) RecordAgentDetectionResult(ctx context.Context, conversationID int64, summary string) error {
	summary = strings.TrimSpace(summary)
	if summary == "" {
		return errors.New("summary must not be empty; when no rule could be written, say why")
	}
	if err := limitOctets("summary", summary, 16000); err != nil {
		return err
	}
	id, err := d.agentRunID(ctx, conversationID)
	if err != nil {
		return err
	}
	res, err := d.ExecContext(ctx, `UPDATE finding_detections SET summary=$2
		WHERE id=$1 AND status='running' AND (summary='' OR summary=$2)`, id, summary)
	if err != nil {
		return fmt.Errorf("record detection result: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 1 {
		return nil
	}
	if err := d.notRunning(ctx, id); err != nil {
		return err
	}
	return ErrDetectionResultRecorded
}

// AgentDetectionFinish ends an agent-path run when its conversation turn ends.
type AgentDetectionFinish struct {
	Status  string // completed, failed or stopped
	EndCode string // a short code; "" means "agent_done" for completed
	Error   string // a fixed sentence; never model, provider or target text
	Outcome string // computed by code from the saved rules; used for completed only
}

// FinishAgentDetection seals the run. A stop or a failure wins over a staged result, so an interrupted run never
// reads as completed; a completed turn without a saved result ends failed with a sentence saying so, and the rules
// saved so far are kept either way. A run that is not pending or running (stopped by the operator, deleted with its
// conversation, recovered after a restart) is left alone, so a replay cannot overwrite a later state.
func (d *DB) FinishAgentDetection(ctx context.Context, id int64, f AgentDetectionFinish) error {
	switch f.Status {
	case "completed", "failed", "stopped":
	default:
		return errors.New("invalid terminal detection status")
	}
	if !detectionOutcomes[f.Outcome] {
		return errors.New("detection outcome is not one of the known outcomes")
	}
	if err := limitChars("end_code", f.EndCode, 64); err != nil {
		return err
	}
	if err := limitOctets("error", f.Error, 2000); err != nil {
		return err
	}
	endCode := f.EndCode
	if endCode == "" && f.Status == "completed" {
		endCode = "agent_done"
	}
	_, err := d.ExecContext(ctx, `UPDATE finding_detections SET
		status = CASE WHEN $2::text='completed' AND summary='' THEN 'failed' ELSE $2::text END,
		outcome = CASE WHEN $2::text='completed' AND summary<>'' THEN $5::text ELSE '' END,
		end_code = CASE WHEN $2::text='completed' AND summary='' THEN 'no_result' ELSE $3::text END,
		error = CASE WHEN $2::text='completed' AND summary='' THEN 'The agent ended without saving the result of the run; its rules are kept, review the conversation and start a new run' ELSE $4::text END,
		finished_at = now()
		WHERE id=$1 AND path='agent' AND status IN ('pending','running')`, id, f.Status, endCode, f.Error, f.Outcome)
	return err
}

// DetectionTrafficPoint is the capture time and role of one bound exchange, for the validator's known attack windows.
type DetectionTrafficPoint struct {
	CapturedAt int64 // Unix seconds, UTC
	Role       string
}

// DetectionOtherTraffic returns the bound traffic of the other findings of the finding's task, oldest first and
// capped at 500 points. Baseline hits inside these times are labelled as known attack windows of the task, so ARTEX's
// own earlier traffic does not make a rule look noisy. A finding without a task has no others.
func (d *DB) DetectionOtherTraffic(ctx context.Context, findingID int64) ([]DetectionTrafficPoint, error) {
	rows, err := d.QueryContext(ctx, `SELECT e.captured_at, b.role
		FROM finding_traffic_bindings b
		JOIN traffic_evidence_snapshots e ON e.id=b.snapshot_id
		JOIN findings f ON f.id=b.finding_id
		WHERE b.finding_id<>$1 AND f.task_id IS NOT NULL AND f.task_id=(SELECT task_id FROM findings WHERE id=$1)
		ORDER BY e.captured_at LIMIT 500`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DetectionTrafficPoint{}
	for rows.Next() {
		var p DetectionTrafficPoint
		if err := rows.Scan(&p.CapturedAt, &p.Role); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
