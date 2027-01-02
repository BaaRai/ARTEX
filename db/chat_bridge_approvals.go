package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Approval pushes of the chat bridges (migration 0019). Every function is
// scoped by the bridge kind, and the state changes are single statements, so
// a button press and the server closing the same message cannot both win.

const (
	// chatBridgeApprovalMaxSendAttempts bounds the sends of one push. A
	// send that fails is retried until this many attempts, then the pair
	// is left alone, so a chat that can never be reached is not retried
	// on every tick forever. Claims the service refused with a requested
	// wait, and claims abandoned before anything was sent, are refunded
	// (send_attempts_refunded) and do not count against the bound: the
	// cap compares send_attempts minus the refunded claims, while
	// send_attempts itself only grows, so attempt fencing never reuses
	// a number a stale caller could close against.
	chatBridgeApprovalMaxSendAttempts = 5
	// chatBridgeApprovalSendRetryBackoff is the pause before a failed
	// send is retried.
	chatBridgeApprovalSendRetryBackoff = 30 * time.Second
)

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
	Audit          *InterceptAudit
	CreatedAt      time.Time
}

// ChatBridgeApprovalsToPush lists pending requests of the tasks chats of kind
// selected that were not pushed to that chat yet, oldest first. A push whose
// send failed before any message was stored is listed again once the retry
// backoff has passed and attempts remain, so one transient send failure does
// not lose the push for good. Only chats in allowedChats are considered, and
// shared chats (any type but private) only when groups is set, so chats that
// cannot act on a push never fill the batch.
func (d *DB) ChatBridgeApprovalsToPush(ctx context.Context, kind string, allowedChats []string, groups bool, limit int) ([]ChatBridgePush, error) {
	if len(allowedChats) == 0 {
		return nil, nil
	}
	chats, err := json.Marshal(allowedChats)
	if err != nil {
		return nil, err
	}
	rows, err := d.QueryContext(ctx, `
SELECT c.chat_id, c.chat_type, p.id, p.task_id, p.agent_name, p.tool_name, p.tool_input, p.reason,
       COALESCE(p.decision_source,''), COALESCE(p.target_key,''), p.audit, p.created_at
FROM intercept_pending p
JOIN chat_bridge_chats c ON c.kind=$1 AND p.task_id = c.task_id::text
WHERE p.status='pending'
  AND c.chat_id IN (SELECT jsonb_array_elements_text($3::jsonb))
  AND (c.chat_type='private' OR $4)
  AND NOT EXISTS (SELECT 1 FROM chat_bridge_approvals a WHERE a.kind=c.kind AND a.chat_id=c.chat_id AND a.pending_id=p.id
    AND NOT (a.closed_by='send-failed' AND a.message_id='' AND a.closed_at IS NOT NULL
             AND a.send_attempts - a.send_attempts_refunded < $5 AND a.closed_at < NOW() - ($6 * INTERVAL '1 second')
             AND (a.send_retry_at IS NULL OR a.send_retry_at <= NOW())))
ORDER BY p.id, c.chat_id
LIMIT $2`, kind, limit, string(chats), groups, chatBridgeApprovalMaxSendAttempts, chatBridgeApprovalSendRetryBackoff.Seconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ChatBridgePush
	for rows.Next() {
		var p ChatBridgePush
		var input []byte
		var auditRaw []byte
		if err := rows.Scan(&p.ChatID, &p.ChatType, &p.PendingID, &p.TaskID, &p.AgentName, &p.ToolName, &input, &p.Reason, &p.DecisionSource, &p.TargetKey, &auditRaw, &p.CreatedAt); err != nil {
			return nil, err
		}
		p.ToolInput = json.RawMessage(input)
		if len(auditRaw) > 0 {
			var audit InterceptAudit
			if json.Unmarshal(auditRaw, &audit) == nil {
				p.Audit = &audit
			}
		}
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
	ExpiresAt   time.Time
	// SendAttempts is the attempt this row is on. Closes are scoped to it,
	// so a caller holding a stale listing cannot close a row another
	// instance re-armed for a retry in the meantime.
	SendAttempts int
	// PendingStatus and DecidedBy are filled by ChatBridgeApprovalsToClose.
	PendingStatus string
	DecidedBy     string
}

// CreateChatBridgeApproval records a push before it is sent, so a second
// pusher (or a restart) cannot send the same request to the same chat twice.
// The request must still be pending, verified under a share lock in the
// statement itself, so a first claim cannot land after a decision was
// recorded and a concurrent decision waits until the claim is recorded.
// A row whose send failed before any message was stored is re-armed for the
// retry: the nonce rotates, so buttons of an earlier attempt that did land
// stop working, and created_at restarts, so the close loop does not treat
// the retry as a stale send. The re-arm re-checks every eligibility
// condition ChatBridgeApprovalsToPush applied, in the statement itself:
// the request is still pending, the retry backoff has passed and attempts
// remain. A caller holding a stale listing therefore cannot re-claim a row
// that was decided, re-closed inside its backoff, or spent its last attempt
// after the listing was read. The claim also requires the exact
// config_version the caller read and an enabled bridge, like the press
// path: a save that removed the chat, disabled the bridge or turned off
// share_text after the tick read its snapshot must not let the worker send
// under the old configuration, least of all on a retry of a pair the old
// configuration already failed to deliver. The bridge row is share-locked
// in the statement, like the pending request, so the version check is
// linearizable against a save: a save that commits while the claim is
// being decided is rechecked against the locked row and refuses the
// claim, instead of the claim reading the old version from its snapshot
// and sending under a configuration the operator just replaced. The
// recorded bridge pause is rechecked the same way, in the claim source
// and again in the re-arm condition: a caller that read no pause before
// its tick, then waited on the bridge lock while a peer instance
// recorded a rate-limit pause, is refused for both a first claim and a
// retry instead of dispatching another push inside the pause. Any other
// existing row (open, sent, spent, decided or expired) is left untouched
// and created is false.
// attempts is
// the send attempt the claim is for; the caller passes it back when it
// stores the sent message or closes the row, so a stale caller cannot act
// on a later attempt of the same row.
func (d *DB) CreateChatBridgeApproval(ctx context.Context, kind, chatID string, pendingID int64, nonceHash, text string, expires time.Time, configVersion int64) (id int64, attempts int, created bool, err error) {
	err = d.QueryRowContext(ctx, `
INSERT INTO chat_bridge_approvals(kind, chat_id, pending_id, nonce_hash, message_text, expires_at)
SELECT $1, $2, $3, $4, $5, $6
FROM intercept_pending p
JOIN chat_bridges b ON b.kind=$1 AND b.enabled AND b.config_version=$9
WHERE p.id=$3 AND p.status='pending' AND (b.approval_cooldown_until IS NULL OR b.approval_cooldown_until <= NOW()) FOR SHARE OF p, b
ON CONFLICT (kind, chat_id, pending_id) DO UPDATE SET
  nonce_hash=EXCLUDED.nonce_hash,
  message_text=EXCLUDED.message_text,
  expires_at=EXCLUDED.expires_at,
  closed_at=NULL,
  closed_by='',
  send_retry_at=NULL,
  created_at=NOW(),
  send_attempts=chat_bridge_approvals.send_attempts+1
WHERE chat_bridge_approvals.closed_by='send-failed'
  AND chat_bridge_approvals.message_id=''
  AND chat_bridge_approvals.closed_at IS NOT NULL
  AND chat_bridge_approvals.send_attempts - chat_bridge_approvals.send_attempts_refunded < $7
  AND chat_bridge_approvals.closed_at < NOW() - ($8 * INTERVAL '1 second')
  AND (chat_bridge_approvals.send_retry_at IS NULL OR chat_bridge_approvals.send_retry_at <= NOW())
  AND EXISTS (SELECT 1 FROM intercept_pending p WHERE p.id=chat_bridge_approvals.pending_id AND p.status='pending')
  AND EXISTS (SELECT 1 FROM chat_bridges b WHERE b.kind=chat_bridge_approvals.kind AND (b.approval_cooldown_until IS NULL OR b.approval_cooldown_until <= NOW()))
RETURNING id, send_attempts`, kind, chatID, pendingID, nonceHash, text, expires, chatBridgeApprovalMaxSendAttempts, chatBridgeApprovalSendRetryBackoff.Seconds(), configVersion).Scan(&id, &attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, false, nil
	}
	return id, attempts, err == nil, err
}

// ErrChatBridgeApprovalNotStored reports that a sent message id was not
// stored because the row was no longer open on that attempt: it was closed
// (for example as send-failed by the stale-send sweep) or re-armed for a
// retry while the send was in flight.
var ErrChatBridgeApprovalNotStored = errors.New("chat bridge approval message not stored: row closed or re-armed")

// SetChatBridgeApprovalMessage stores the chat app's id of the sent message,
// scoped to the attempt that sent it and to a row that is still open: a send
// that only returns after the row was re-armed for a retry must not
// overwrite the retry's message id, and a store that lands after the
// stale-send sweep closed the row as send-failed must not write the id into
// the closed row, which would leave delivered buttons that refuse every
// press and a push that is never retried because message_id is set. Leaving
// message_id empty keeps the send-failed retry path in charge: the re-arm
// rotates the nonce, so the late message's buttons stay dead and a fresh
// push replaces it.
func (d *DB) SetChatBridgeApprovalMessage(ctx context.Context, id int64, attempts int, messageID string) error {
	res, err := d.ExecContext(ctx, `UPDATE chat_bridge_approvals SET message_id=$3 WHERE id=$1 AND send_attempts=$2 AND closed_at IS NULL`, id, attempts, messageID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrChatBridgeApprovalNotStored
	}
	return nil
}

// UseChatBridgeApproval spends the nonce of a button press. It succeeds once,
// for the chat and message the buttons were sent to, before they expire, and
// closes the buttons in the same statement. It returns nil when the press
// does not count: unknown nonce, another chat or message, expired, used, or
// the bridge's configuration changed (config_version) or was disabled since
// the caller read it, so a member removed after the dispatch snapshot cannot
// spend a button with stale access.
func (d *DB) UseChatBridgeApproval(ctx context.Context, kind, chatID, messageID, nonceHash, by string, configVersion int64) (*ChatBridgeApproval, error) {
	var a ChatBridgeApproval
	err := d.QueryRowContext(ctx, `
UPDATE chat_bridge_approvals a SET closed_at=NOW(), closed_by=$5
FROM chat_bridges b
WHERE a.kind=$1 AND b.kind=a.kind AND b.config_version=$6 AND b.enabled
  AND a.chat_id=$2 AND a.message_id=$3 AND a.message_id<>'' AND a.nonce_hash=$4
  AND a.closed_at IS NULL AND a.expires_at > NOW()
RETURNING a.id, a.kind, a.chat_id, a.pending_id, a.message_id, a.message_text, a.expires_at`,
		kind, chatID, messageID, nonceHash, by, configVersion).Scan(&a.ID, &a.Kind, &a.ChatID, &a.PendingID, &a.MessageID, &a.MessageText, &a.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// UseChatBridgeApprovalHashes behaves like UseChatBridgeApproval but matches
// any hash in nonceHashes atomically, allowing block actions to spend either a
// block-only push hash or a full-action push hash while allow actions match
// only the full-action hash.
func (d *DB) UseChatBridgeApprovalHashes(ctx context.Context, kind, chatID, messageID string, nonceHashes []string, by string, configVersion int64) (*ChatBridgeApproval, error) {
	filtered := make([]string, 0, len(nonceHashes))
	for _, h := range nonceHashes {
		if h != "" {
			filtered = append(filtered, h)
		}
	}
	if len(filtered) == 0 {
		return nil, nil
	}
	rawHashes, err := json.Marshal(filtered)
	if err != nil {
		return nil, err
	}
	var a ChatBridgeApproval
	err = d.QueryRowContext(ctx, `
UPDATE chat_bridge_approvals a SET closed_at=NOW(), closed_by=$5
FROM chat_bridges b
WHERE a.kind=$1 AND b.kind=a.kind AND b.config_version=$6 AND b.enabled
  AND a.chat_id=$2 AND a.message_id=$3 AND a.message_id<>''
  AND a.nonce_hash IN (SELECT jsonb_array_elements_text($4::jsonb))
  AND a.closed_at IS NULL AND a.expires_at > NOW()
RETURNING a.id, a.kind, a.chat_id, a.pending_id, a.message_id, a.message_text, a.expires_at`,
		kind, chatID, messageID, string(rawHashes), by, configVersion).Scan(&a.ID, &a.Kind, &a.ChatID, &a.PendingID, &a.MessageID, &a.MessageText, &a.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// ChatBridgeApprovalsToClose lists open pushes whose buttons should stop
// working: the request was decided elsewhere (in ARTEX, by a rule timeout or
// in another chat), the buttons expired, or the send never completed.
func (d *DB) ChatBridgeApprovalsToClose(ctx context.Context, kind string, limit int) ([]ChatBridgeApproval, error) {
	rows, err := d.QueryContext(ctx, `
SELECT a.id, a.kind, a.chat_id, a.pending_id, a.message_id, a.message_text, a.expires_at, a.send_attempts, p.status, COALESCE(p.decided_by,'')
FROM chat_bridge_approvals a
JOIN intercept_pending p ON p.id = a.pending_id
WHERE a.kind=$1 AND a.closed_at IS NULL
  AND (p.status <> 'pending' OR a.expires_at <= NOW()
       OR (a.message_id='' AND a.created_at < NOW() - INTERVAL '2 minutes'))
ORDER BY a.id
LIMIT $2`, kind, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ChatBridgeApproval
	for rows.Next() {
		var a ChatBridgeApproval
		if err := rows.Scan(&a.ID, &a.Kind, &a.ChatID, &a.PendingID, &a.MessageID, &a.MessageText, &a.ExpiresAt, &a.SendAttempts, &a.PendingStatus, &a.DecidedBy); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// CloseChatBridgeApproval closes the buttons of a push, scoped to the send
// attempt the caller observed: a stale listing cannot close a row that was
// re-armed for a retry after the listing was read, which would mark the
// retry send-failed with its message stored and lose it for good. A
// send-failed close additionally requires that no message id is stored: the
// stale-send sweep lists rows by age, and a send whose store landed after
// the listing was read must not be closed as send-failed, which would leave
// delivered buttons that refuse every press and never retry. Other closes
// (decided, expired) still apply to delivered rows. A positive retryAfter
// (the chat service asked for a wait, e.g. Telegram's retry_after) is
// recorded with a send-failed close, so the retry is not released before
// the wait ends, but only while identity is still the stored connection:
// the bridge row is locked before the close is decided, the same lock
// order as the save and the record, so a bot replaced between the record
// and this close, or while the record was failing, does not get the old
// bot's wait written back onto the row its save just cleared. A close
// without a wait keeps any wait already recorded on the row, so the
// stale-send sweep closing a row whose rate-limit close was interrupted
// does not drop the wait to zero. refundAttempt marks a claim that must
// not spend one of the five attempts, a send the service refused with a
// requested wait or a claim abandoned before anything was sent because
// the configuration changed: the refund is recorded once per attempt,
// whether or not this call is the one that closes the row, so a retried
// close and a close that loses to the stale-send sweep neither refund
// twice nor lose the refund. It reports whether this call closed the
// buttons; false means a press, another closer, a re-arm, or a stored
// message was first.
func (d *DB) CloseChatBridgeApproval(ctx context.Context, id int64, attempts int, by string, retryAfter time.Duration, identity string, refundAttempt bool) (bool, error) {
	if identity == "" && !refundAttempt {
		res, err := d.ExecContext(ctx, `UPDATE chat_bridge_approvals SET closed_at=NOW(), closed_by=$2,
  send_retry_at=CASE WHEN $4 > 0 THEN NOW() + ($4 * INTERVAL '1 second') ELSE send_retry_at END
WHERE id=$1 AND closed_at IS NULL AND send_attempts=$3
  AND NOT ($2 = 'send-failed' AND message_id <> '')`, id, by, attempts, retryAfter.Seconds())
		if err != nil {
			return false, err
		}
		n, _ := res.RowsAffected()
		return n > 0, nil
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if retryAfter > 0 {
		// Fence the wait write against a replacement save. The kind is
		// read without a lock first so the bridge row can be locked
		// before the approval row, the lock order the save, the claim
		// and the record already use.
		var kind string
		err := tx.QueryRowContext(ctx, `SELECT kind FROM chat_bridge_approvals WHERE id=$1`, id).Scan(&kind)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		var stored string
		err = tx.QueryRowContext(ctx, `SELECT config_identity FROM chat_bridges WHERE kind=$1 FOR UPDATE`, kind).Scan(&stored)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
		if stored != "" && stored != identity {
			retryAfter = 0 // the bot was replaced: its wait is not the replacement's
		}
	}
	if refundAttempt {
		if _, err := tx.ExecContext(ctx, `UPDATE chat_bridge_approvals
SET send_attempts_refunded=send_attempts_refunded+1, send_attempt_refunded=$2
WHERE id=$1 AND send_attempts=$2 AND send_attempt_refunded <> $2`, id, attempts); err != nil {
			return false, err
		}
	}
	res, err := tx.ExecContext(ctx, `UPDATE chat_bridge_approvals SET closed_at=NOW(), closed_by=$2,
  send_retry_at=CASE WHEN $4 > 0 THEN NOW() + ($4 * INTERVAL '1 second') ELSE send_retry_at END
WHERE id=$1 AND closed_at IS NULL AND send_attempts=$3
  AND NOT ($2 = 'send-failed' AND message_id <> '')`, id, by, attempts, retryAfter.Seconds())
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return n > 0, nil
}

// RecordChatBridgeApprovalRetryAfter stores the wait a rate-limited send
// asked for, before the send-failed close. Writing the wait first means
// it survives even when the close is interrupted (shutdown, a dropped
// connection). The bridge-wide deadline lives on the bridge row, scoped
// to the configuration identity that received the refusal: it is
// recovered after a restart and by a replacement server, it survives the
// refused row being archived away with its task, and a late refusal from
// a replaced bot cannot restore a deadline the replacement cleared,
// because the write only lands while identity is still the stored
// configuration (an empty stored identity is a bridge saved before
// migration 0052, whose first save has not happened yet; a token
// replacement is a save, so the fence is in force where it matters). The
// refused row also keeps its own wait, scoped to the observed attempt
// only: the stale-send sweep may already have closed that attempt as
// send-failed during the send, and dropping the wait then would release
// the pair early. The refused claim is refunded in the same write, once
// per attempt, so waiting out the limit does not spend one of the five
// attempts and a refusal on the fifth claim is still re-armed after the
// wait. A later deadline wins. The bridge row is written
// before the approval row, the same lock order as the claim and the
// save, so the three cannot deadlock each other. It reports whether the
// wait was recorded: false means the bot was replaced while the send was
// in flight, and the caller must not write the wait through the
// send-failed close either, which would restore it for the replacement.
func (d *DB) RecordChatBridgeApprovalRetryAfter(ctx context.Context, kind, identity string, id int64, attempts int, wait time.Duration) (bool, error) {
	if wait <= 0 {
		return false, nil
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE chat_bridges
SET approval_cooldown_until=GREATEST(COALESCE(approval_cooldown_until, NOW()), NOW() + ($3 * INTERVAL '1 second')),
    approval_cooldown_identity=$2
WHERE kind=$1 AND config_identity IN ('', $2)`, kind, identity, wait.Seconds())
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil // the bot was replaced while the send was in flight
	}
	if _, err := tx.ExecContext(ctx, `UPDATE chat_bridge_approvals
SET send_retry_at=GREATEST(COALESCE(send_retry_at, NOW()), NOW() + ($3 * INTERVAL '1 second')),
    send_attempts_refunded=send_attempts_refunded + CASE WHEN send_attempt_refunded <> $2 THEN 1 ELSE 0 END,
    send_attempt_refunded=$2
WHERE id=$1 AND send_attempts=$2`, id, attempts, wait.Seconds()); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// ChatBridgeApprovalCooldown returns the not-before deadline a
// rate-limited approval send recorded for the configuration identity, or
// the zero time when none is in force for it. The deadline lives on the
// bridge row, so it is recovered after a restart and by a replacement
// server; the in-memory deadline of one process alone would let the next
// process claim attempts during the wait the service asked for. A
// deadline recorded for another identity, a replaced bot, is not
// returned.
func (d *DB) ChatBridgeApprovalCooldown(ctx context.Context, kind, identity string) (time.Time, error) {
	var until sql.NullTime
	err := d.QueryRowContext(ctx, `SELECT approval_cooldown_until FROM chat_bridges
WHERE kind=$1 AND approval_cooldown_identity=$2 AND approval_cooldown_until > NOW()`, kind, identity).Scan(&until)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return until.Time, nil
}
