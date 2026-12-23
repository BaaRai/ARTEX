package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Approval pushes of the chat bridges (migrations 0019, 0050, 0051 and 0052). Every function is
// scoped by the bridge kind, and the state changes are single statements, so
// a button press and the server closing the same message cannot both win.

// ChatBridgePush is one pending approval request to push to one chat: the
// pending request belongs to the task the chat selected.
type ChatBridgePush struct {
	ChatID         string
	ChatType       string
	PendingID      int64
	TaskID         string
	AgentName      string
	ToolName       string
	ToolInput      json.RawMessage
	Reason         string
	DecisionSource string
	TargetKey      string // host:port for a target request, "" otherwise
	Audit          json.RawMessage
	CreatedAt      time.Time
}

// ChatBridgeApprovalsToPush lists pending requests of the tasks chats of kind
// selected that have no live push in that chat yet. A row from a replaced
// connection does not block a fresh push to the current one, even if that old
// row was closed as expired or send-failed. Rows closed on the current
// connection remain deduplication tombstones, except a send-failed row with no
// stored message id whose transport confirmed no delivery: the same
// connection may retry it. New work sorts before retries, and retries sort by
// least-recent attempt, so a batch of failing chats cannot starve healthy ones.
// allowLegacy keeps Telegram's pre-connection rows blocking. Only chats in
// allowedChats are considered, and shared chats (any type but private) only
// when groups is set, so chats that cannot act on a push never fill the batch.
func (d *DB) ChatBridgeApprovalsToPush(ctx context.Context, kind string, allowedChats []string, groups bool, connection string, allowLegacy bool, limit int) ([]ChatBridgePush, error) {
	if len(allowedChats) == 0 {
		return nil, nil
	}
	chats, err := json.Marshal(allowedChats)
	if err != nil {
		return nil, err
	}
	rows, err := d.QueryContext(ctx, `
SELECT c.chat_id, c.chat_type, p.id, p.task_id, p.agent_name, p.tool_name, p.tool_input, p.reason,
       COALESCE(p.decision_source,''), COALESCE(p.target_key,''), COALESCE(p.audit,'{}'::jsonb), p.created_at
FROM intercept_pending p
JOIN chat_bridge_chats c ON c.kind=$1 AND p.task_id = c.task_id::text
WHERE p.status='pending'
  AND c.chat_id IN (SELECT jsonb_array_elements_text($3::jsonb))
  AND (c.chat_type='private' OR $4)
  AND NOT EXISTS (
      SELECT 1 FROM chat_bridge_approvals a
      WHERE a.kind=c.kind AND a.chat_id=c.chat_id AND a.pending_id=p.id
        AND (a.closed_at IS NULL
             OR (a.closed_by <> 'connection-changed'
                 AND (a.connection = $5 OR ($6 AND a.connection = ''))
                 AND NOT (a.closed_by = 'send-failed' AND a.message_id = '')))
  )
ORDER BY
  CASE WHEN EXISTS (
      SELECT 1 FROM chat_bridge_approvals a
      WHERE a.kind=c.kind AND a.chat_id=c.chat_id AND a.pending_id=p.id
        AND a.closed_at IS NOT NULL
        AND a.closed_by='send-failed' AND a.message_id=''
        AND (a.connection=$5 OR ($6 AND a.connection=''))
  ) THEN 1 ELSE 0 END,
  COALESCE((
      SELECT MAX(a.created_at) FROM chat_bridge_approvals a
      WHERE a.kind=c.kind AND a.chat_id=c.chat_id AND a.pending_id=p.id
  ), p.created_at),
  p.id, c.chat_id
LIMIT $2`, kind, limit, string(chats), groups, connection, allowLegacy)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ChatBridgePush
	for rows.Next() {
		var p ChatBridgePush
		var input, audit []byte
		if err := rows.Scan(&p.ChatID, &p.ChatType, &p.PendingID, &p.TaskID, &p.AgentName, &p.ToolName, &input, &p.Reason, &p.DecisionSource, &p.TargetKey, &audit, &p.CreatedAt); err != nil {
			return nil, err
		}
		p.ToolInput = json.RawMessage(input)
		p.Audit = json.RawMessage(audit)
		out = append(out, p)
	}
	return out, rows.Err()
}

// ChatBridgeApproval is one pushed approval message.
type ChatBridgeApproval struct {
	ID          int64
	Kind        string
	ChatID      string
	PendingID   int64
	MessageID   string
	MessageText string
	// Connection is the fingerprint of the bot and API endpoint this message
	// was sent through. Empty for rows written before it was recorded.
	Connection string
	ExpiresAt  time.Time
	// PendingStatus and DecidedBy are filled by ChatBridgeApprovalsToClose.
	PendingStatus string
	DecidedBy     string
}

// CreateChatBridgeApproval records a push before it is sent, so a second
// pusher (or a restart) cannot send the same request to the same chat twice.
// connection binds the row to the bot and API endpoint that received it.
// created is false when an open row already exists. A row closed by connection
// replacement does not conflict: the new connection gets its own row and
// nonce, while the old row stays closed and unusable.
func (d *DB) CreateChatBridgeApproval(ctx context.Context, kind, chatID string, pendingID int64, nonceHash, text, connection string, expires time.Time) (id int64, created bool, err error) {
	err = d.QueryRowContext(ctx, `
INSERT INTO chat_bridge_approvals(kind, chat_id, pending_id, nonce_hash, message_text, connection, expires_at)
VALUES($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT DO NOTHING
RETURNING id`, kind, chatID, pendingID, nonceHash, text, connection, expires).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return id, err == nil, err
}

// RetryChatBridgeApproval reopens the latest same-connection push whose send
// the transport confirmed did not deliver a message, replacing its nonce, text
// and expiry. Reusing the row lets a restored connection deliver the same
// request without accumulating a new closed row on every retry. It returns
// retried=false when there is no such row, or another pusher already reopened
// it. An open row is never replaced.
func (d *DB) RetryChatBridgeApproval(ctx context.Context, kind, chatID string, pendingID int64, connection, nonceHash, text string, allowLegacy bool, expires time.Time) (id int64, retried bool, err error) {
	err = d.QueryRowContext(ctx, `
UPDATE chat_bridge_approvals AS a
SET nonce_hash=$5, message_text=$6, connection=$4, expires_at=$7,
    message_id='', closed_at=NULL, closed_by='', created_at=NOW()
WHERE a.id = (
    SELECT id FROM chat_bridge_approvals
    WHERE kind=$1 AND chat_id=$2 AND pending_id=$3
      AND closed_at IS NOT NULL AND closed_by='send-failed' AND message_id=''
      AND (connection=$4 OR ($8 AND connection=''))
    ORDER BY id DESC
    LIMIT 1
)
  AND a.closed_at IS NOT NULL
  AND NOT EXISTS (
      SELECT 1 FROM chat_bridge_approvals open
      WHERE open.kind=$1 AND open.chat_id=$2 AND open.pending_id=$3
        AND open.closed_at IS NULL
  )
RETURNING a.id`, kind, chatID, pendingID, connection, nonceHash, text, expires, allowLegacy).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return id, err == nil, err
}

// SetChatBridgeApprovalMessage stores the chat app's id of the sent message.
func (d *DB) SetChatBridgeApprovalMessage(ctx context.Context, id int64, messageID string) error {
	_, err := d.ExecContext(ctx, `UPDATE chat_bridge_approvals SET message_id=$2 WHERE id=$1`, id, messageID)
	return err
}

// UseChatBridgeApproval spends the nonce of a button press. It succeeds once,
// for the chat and message the buttons were sent to, before they expire, and
// closes the buttons in the same statement. It returns nil when the press
// does not count: unknown nonce, another chat or message, expired, used, a
// different transport connection, or a bridge whose configuration changed
// (config_version) or was disabled since the caller read it.
//
// allowLegacy permits rows written before connection tracking (empty
// connection) to be spent. The server sets it only for Telegram, whose rows
// predate the column; Discord rows always carry a connection.
func (d *DB) UseChatBridgeApproval(ctx context.Context, kind, chatID, messageID, nonceHash, by string, configVersion int64, connection string, allowLegacy bool) (*ChatBridgeApproval, error) {
	var a ChatBridgeApproval
	err := d.QueryRowContext(ctx, `
UPDATE chat_bridge_approvals a SET closed_at=NOW(), closed_by=$5
FROM chat_bridges b
WHERE a.kind=$1 AND b.kind=a.kind AND b.config_version=$6 AND b.enabled
  AND a.chat_id=$2 AND a.message_id=$3 AND a.message_id<>'' AND a.nonce_hash=$4
  AND a.closed_at IS NULL AND a.expires_at > NOW()
  AND (a.connection = $7 OR ($8 AND a.connection = ''))
RETURNING a.id, a.kind, a.chat_id, a.pending_id, a.message_id, a.message_text, a.expires_at`,
		kind, chatID, messageID, nonceHash, by, configVersion, connection, allowLegacy).Scan(&a.ID, &a.Kind, &a.ChatID, &a.PendingID, &a.MessageID, &a.MessageText, &a.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// ReopenChatBridgeApproval restores the buttons of a press whose decision
// rolled back before committing, such as a failed egress grant. Only the press
// that closed this row can restore it, and only while the request is still
// pending and the button has not expired. Callers never use this after a
// committed decision.
func (d *DB) ReopenChatBridgeApproval(ctx context.Context, id int64, by string) (bool, error) {
	res, err := d.ExecContext(ctx, `
UPDATE chat_bridge_approvals a
SET closed_at=NULL, closed_by=''
FROM intercept_pending p
WHERE a.id=$1 AND a.closed_by=$2 AND a.closed_at IS NOT NULL
  AND p.id=a.pending_id AND p.status='pending' AND a.expires_at > NOW()`, id, by)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ChatBridgeApprovalsToClose lists open pushes whose buttons should stop
// working: the request was decided elsewhere (in ARTEX, by a rule timeout or
// in another chat), the buttons expired, the send never completed, or the
// transport connection was replaced. The last group is closed without an
// edit so the stored message never reaches the replacement destination.
//
// allowLegacy keeps rows written before connection tracking (empty connection)
// open when they are otherwise live. It is for Telegram only: such a row on
// any other transport cannot be proven to belong to the current destination,
// so it is selected for closure too.
func (d *DB) ChatBridgeApprovalsToClose(ctx context.Context, kind, connection string, allowLegacy bool, limit int) ([]ChatBridgeApproval, error) {
	rows, err := d.QueryContext(ctx, `
SELECT a.id, a.kind, a.chat_id, a.pending_id, a.message_id, a.message_text, a.connection, a.expires_at, p.status, COALESCE(p.decided_by,'')
FROM chat_bridge_approvals a
JOIN intercept_pending p ON p.id = a.pending_id
WHERE a.kind=$1 AND a.closed_at IS NULL
  AND (p.status <> 'pending' OR a.expires_at <= NOW()
       OR (a.message_id='' AND a.created_at < NOW() - INTERVAL '2 minutes')
       OR (a.connection <> '' AND a.connection <> $3)
       OR (NOT $4 AND a.connection = ''))
ORDER BY a.id
LIMIT $2`, kind, limit, connection, allowLegacy)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ChatBridgeApproval
	for rows.Next() {
		var a ChatBridgeApproval
		if err := rows.Scan(&a.ID, &a.Kind, &a.ChatID, &a.PendingID, &a.MessageID, &a.MessageText, &a.Connection, &a.ExpiresAt, &a.PendingStatus, &a.DecidedBy); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// CloseChatBridgeApproval closes the buttons of a push. It reports whether
// this call closed them; false means a press or another closer was first.
func (d *DB) CloseChatBridgeApproval(ctx context.Context, id int64, by string) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE chat_bridge_approvals SET closed_at=NOW(), closed_by=$2 WHERE id=$1 AND closed_at IS NULL`, id, by)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
