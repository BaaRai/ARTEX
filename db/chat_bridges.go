package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"
)

// The credential and destination fields of each bridge kind, declared
// here because the identity hash below needs them and package
// chatbridge, which owns the transports, reads stored secrets through
// this package. The transports return these same lists from their
// SecretKeys and DestinationKeys methods.
var chatBridgeSecretKeys = map[string][]string{
	"telegram": {"bot_token"},
}

var chatBridgeDestinationKeys = map[string][]string{
	"telegram": {"base_url"},
}

// ChatBridgeSecretKeys names the configuration fields of a kind that
// are credentials, or nil for an unregistered kind.
func ChatBridgeSecretKeys(kind string) []string {
	return append([]string(nil), chatBridgeSecretKeys[kind]...)
}

// ChatBridgeDestinationKeys names the configuration fields of a kind
// that decide where its credentials are sent, or nil for an
// unregistered kind.
func ChatBridgeDestinationKeys(kind string) []string {
	return append([]string(nil), chatBridgeDestinationKeys[kind]...)
}

// ChatBridge is the stored configuration of one inbound chat bridge
// (migrations 0015, 0016 and 0018). Config is the decrypted JSON; parsing it is
// left to package chatbridge, like notification channel configs.
type ChatBridge struct {
	ID           int64           `json:"id"`
	Kind         string          `json:"kind"`
	Enabled      bool            `json:"enabled"`
	Config       json.RawMessage `json:"config"`
	AllowedChats []string        `json:"allowed_chats"`
	// AllowedUsers are the senders served inside an allowed group chat.
	AllowedUsers []string `json:"allowed_users"`
	// ShareText allows filtered excerpts of free-form text (main-agent
	// answers, task descriptions) in what the bot sends. Off by default.
	ShareText  bool  `json:"share_text"`
	PollOffset int64 `json:"poll_offset"`
	// ConfigVersion grows on every save; SetChatBridgeOffset only writes for
	// the version the poller read.
	ConfigVersion int64     `json:"config_version"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// ErrChatBridgeNotFound is returned when no row exists for a kind.
var ErrChatBridgeNotFound = errors.New("chat bridge not configured")

const chatBridgeCols = `id, kind, enabled, config, allowed_chats, allowed_users, share_text, poll_offset, config_version, created_at, updated_at`

func scanChatBridge(sc interface{ Scan(...any) error }) (*ChatBridge, error) {
	var b ChatBridge
	var cfg, allowed, users string
	if err := sc.Scan(&b.ID, &b.Kind, &b.Enabled, &cfg, &allowed, &users, &b.ShareText, &b.PollOffset, &b.ConfigVersion, &b.CreatedAt, &b.UpdatedAt); err != nil {
		return nil, err
	}
	plain, err := openSecret(colChatBridgeConfig, cfg)
	if err != nil {
		return nil, err
	}
	b.Config = json.RawMessage(plain)
	if err := json.Unmarshal([]byte(allowed), &b.AllowedChats); err != nil {
		return nil, err
	}
	if b.AllowedChats == nil {
		b.AllowedChats = []string{}
	}
	if err := json.Unmarshal([]byte(users), &b.AllowedUsers); err != nil {
		return nil, err
	}
	if b.AllowedUsers == nil {
		b.AllowedUsers = []string{}
	}
	return &b, nil
}

// ChatBridgeByKind returns the bridge of a transport kind.
func (d *DB) ChatBridgeByKind(ctx context.Context, kind string) (*ChatBridge, error) {
	row := d.QueryRowContext(ctx, `SELECT `+chatBridgeCols+` FROM chat_bridges WHERE kind=$1`, kind)
	b, err := scanChatBridge(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrChatBridgeNotFound
	}
	return b, err
}

// ChatBridgeConfigIdentity identifies the connection one bridge
// configuration sends through, bot token included, without exposing it:
// a hash of the canonical JSON of the transport's credential and
// destination fields only. The approval rate-limit deadline is scoped
// to this identity, so a wait one bot received is never applied to its
// replacement, and a save that keeps the connection keeps the wait,
// even when it changes a stored field the transport never reads: such a
// field must not clear a committed cooldown while Telegram still sees
// the same credential at the same address. An unregistered kind has no
// declared fields, so its whole configuration is hashed.
// Canonicalizing through a map makes the identity independent of key
// order and spacing in the stored JSON.
func ChatBridgeConfigIdentity(kind string, config json.RawMessage) (string, error) {
	if len(config) == 0 {
		config = json.RawMessage(`{}`)
	}
	var decoded map[string]any
	if err := json.Unmarshal(config, &decoded); err != nil {
		return "", err
	}
	if decoded == nil {
		decoded = map[string]any{}
	}
	if keys := append(ChatBridgeSecretKeys(kind), ChatBridgeDestinationKeys(kind)...); len(keys) > 0 {
		scoped := map[string]any{}
		for _, key := range keys {
			if value, present := decoded[key]; present {
				scoped[key] = value
			}
		}
		decoded = scoped
	}
	canonical, err := json.Marshal(decoded)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// SaveChatBridge creates or replaces the configuration of b.Kind and bumps its
// config version. resetOffset clears the update cursor in the same statement;
// the caller sets it when the bot token changed, because update ids are per
// bot and the old cursor means nothing to the new one. The recorded approval
// rate-limit deadline is cleared only when the saved configuration is not
// the one the deadline belongs to, decided in the statement from the stored
// identity rather than the caller's reset flag: a rate limit the old bot
// hit says nothing about the replacement bot, which the service may limit
// independently, but an overlapping save whose reset flag was derived from
// a superseded token must not erase the current bot's wait.
func (d *DB) SaveChatBridge(ctx context.Context, b *ChatBridge, resetOffset bool) (*ChatBridge, error) {
	if b.Config == nil {
		b.Config = json.RawMessage(`{}`)
	}
	if b.AllowedChats == nil {
		b.AllowedChats = []string{}
	}
	if b.AllowedUsers == nil {
		b.AllowedUsers = []string{}
	}
	cfg, err := sealSecret(colChatBridgeConfig, string(b.Config))
	if err != nil {
		return nil, err
	}
	allowed, err := json.Marshal(b.AllowedChats)
	if err != nil {
		return nil, err
	}
	users, err := json.Marshal(b.AllowedUsers)
	if err != nil {
		return nil, err
	}
	identity, err := ChatBridgeConfigIdentity(b.Kind, b.Config)
	if err != nil {
		return nil, err
	}
	// The per-row waits of refused sends are cleared in the same
	// transaction when the connection actually changes, for the same
	// reason as the bridge-wide deadline: the replacement bot is not
	// held back by the old bot's limit. The previous identity is read
	// and locked before the upsert, in its own statement: as CTEs of one
	// statement the upsert may execute first, and the locking read then
	// skips the row the same statement modified, so the clear silently
	// does nothing. Separate statements also give the clear a fresh
	// snapshot after the lock wait, so a wait the old bot's record
	// transaction committed while this save waited on the bridge lock
	// is seen and cleared instead of surviving on its approval row.
	// Overlapping saves serialize on the row lock: a save of the
	// already-current connection, however stale its reset flag, clears
	// nothing.
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var previous string
	err = tx.QueryRowContext(ctx, `SELECT config_identity FROM chat_bridges WHERE kind=$1 FOR UPDATE`, b.Kind).Scan(&previous)
	found := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	saved, err := scanChatBridge(tx.QueryRowContext(ctx, `
INSERT INTO chat_bridges(kind, enabled, config, allowed_chats, allowed_users, share_text, config_identity)
VALUES($1, $2, $3::jsonb, $4::jsonb, $6::jsonb, $7, $8)
ON CONFLICT (kind) DO UPDATE SET
    enabled=EXCLUDED.enabled, config=EXCLUDED.config, allowed_chats=EXCLUDED.allowed_chats,
    allowed_users=EXCLUDED.allowed_users, share_text=EXCLUDED.share_text,
    poll_offset=CASE WHEN $5 THEN 0 ELSE chat_bridges.poll_offset END,
    config_identity=EXCLUDED.config_identity,
    approval_cooldown_until=CASE WHEN chat_bridges.approval_cooldown_identity <> EXCLUDED.config_identity
        THEN NULL ELSE chat_bridges.approval_cooldown_until END,
    approval_cooldown_identity=CASE WHEN chat_bridges.approval_cooldown_identity <> EXCLUDED.config_identity
        THEN '' ELSE chat_bridges.approval_cooldown_identity END,
    config_version=chat_bridges.config_version+1, updated_at=NOW()
RETURNING `+chatBridgeCols, b.Kind, b.Enabled, cfg, string(allowed), resetOffset, string(users), b.ShareText, identity))
	if err != nil {
		return nil, err
	}
	if found && previous != identity {
		if _, err := tx.ExecContext(ctx, `UPDATE chat_bridge_approvals SET send_retry_at=NULL
WHERE kind=$1 AND send_retry_at IS NOT NULL`, b.Kind); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return saved, nil
}

// SetChatBridgeOffset records the transport cursor for the configuration
// version the poller read. It only moves forward, and it does nothing once
// the configuration was saved again, so neither a slow writer nor a poller
// of a replaced token can move the cursor of the current bot. It reports
// whether the cursor was written.
func (d *DB) SetChatBridgeOffset(ctx context.Context, kind string, version, offset int64) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE chat_bridges SET poll_offset=$3
WHERE kind=$1 AND config_version=$2 AND poll_offset < $3`, kind, version, offset)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ChatBridgeTask returns the task a chat selected with /task, or "" when it
// selected none (or the task was deleted since).
func (d *DB) ChatBridgeTask(ctx context.Context, kind, chatID string) (string, error) {
	var id int64
	err := d.QueryRowContext(ctx, `SELECT task_id FROM chat_bridge_chats WHERE kind=$1 AND chat_id=$2`, kind, chatID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return strconv.FormatInt(id, 10), nil
}

// SetChatBridgeTask records the task a chat works on, and the chat's type
// (approval pushes need it). The bridge row of kind must exist, and so must
// the task.
func (d *DB) SetChatBridgeTask(ctx context.Context, kind, chatID, chatType string, taskID int64) error {
	_, err := d.ExecContext(ctx, `INSERT INTO chat_bridge_chats(kind, chat_id, task_id, chat_type) VALUES($1, $2, $3, $4)
ON CONFLICT (kind, chat_id) DO UPDATE SET task_id=EXCLUDED.task_id, chat_type=EXCLUDED.chat_type, updated_at=NOW()`, kind, chatID, taskID, chatType)
	return err
}
