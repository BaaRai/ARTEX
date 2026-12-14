package db

import (
	"encoding/json"
	"fmt"
	"time"
)

// DecisionLedger is one resolved intercept captured by the trg_decision_ledger
// trigger the moment its intercept_pending row left 'pending' (or was born
// final). Rows are an append-only point-in-time snapshot: tool input, audit
// detail and who-decided metadata, preserved even if the pending row is later
// rewritten or deleted. Application code never updates or deletes them.
type DecisionLedger struct {
	ID              int64            `json:"id"`
	PendingID       int64            `json:"pending_id"`
	TaskID          *string          `json:"task_id"`
	ConversationID  *int64           `json:"conversation_id"`
	AgentName       string           `json:"agent_name"`
	ToolName        string           `json:"tool_name"`
	ToolInput       json.RawMessage  `json:"tool_input"`
	RuleID          *int64           `json:"rule_id"`
	DecisionSource  string           `json:"decision_source"`
	DecidedBy       string           `json:"decided_by"`
	Approver        string           `json:"approver"`
	ApproverAddr    string           `json:"approver_addr"`
	Status          string           `json:"status"`
	EffectiveAction string           `json:"effective_action"`
	Reason          string           `json:"reason"`
	Audit           *json.RawMessage `json:"audit,omitempty"`
	CreatedAt       time.Time        `json:"created_at"`
	DecidedAt       time.Time        `json:"decided_at"`
	LoggedAt        time.Time        `json:"logged_at"`
}

// ListDecisionLedger returns ledger entries, most recent first. An empty taskID
// spans all tasks. limit and offset are applied as given; callers clamp them.
func (d *DB) ListDecisionLedger(taskID string, limit, offset int) ([]DecisionLedger, error) {
	query := `SELECT id, pending_id, task_id, conversation_id, agent_name, tool_name, tool_input,
	        rule_id, decision_source, decided_by, approver, approver_addr, status, effective_action,
	        reason, audit, created_at, decided_at, logged_at FROM decision_ledger`
	args := []any{}
	if taskID != "" {
		query += ` WHERE task_id = $1`
		args = append(args, taskID)
	}
	query += fmt.Sprintf(` ORDER BY decided_at DESC, id DESC LIMIT $%d OFFSET $%d`, len(args)+1, len(args)+2)
	args = append(args, limit, offset)
	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DecisionLedger{} // an empty ledger is [] in the API, not null
	for rows.Next() {
		var r DecisionLedger
		if err := rows.Scan(
			&r.ID, &r.PendingID, &r.TaskID, &r.ConversationID, &r.AgentName, &r.ToolName, &r.ToolInput,
			&r.RuleID, &r.DecisionSource, &r.DecidedBy, &r.Approver, &r.ApproverAddr, &r.Status, &r.EffectiveAction,
			&r.Reason, &r.Audit, &r.CreatedAt, &r.DecidedAt, &r.LoggedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
