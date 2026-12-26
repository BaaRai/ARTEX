package db

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"strings"
)

// ErrChatGPTConnectionStale is returned by SaveChatGPTConnectionContext when
// another process (a different artex/artex-worker replica) saved this
// connection after the caller's copy was read. The caller must reload the
// connection (ChatGPTConnectionContext) and retry against the fresh state
// instead of blindly overwriting it.
var ErrChatGPTConnectionStale = errors.New("chatgpt connection changed since it was read")

// newChatGPTConnectionID returns a short random id for a new ChatGPT
// connection slot. Kept local (rather than importing chatgptauth, which
// imports db for its own token storage) to avoid an import cycle.
func newChatGPTConnectionID() (string, error) {
	b := make([]byte, 9)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "cgpt_" + base64.RawURLEncoding.EncodeToString(b), nil
}

// ChatGPTConnection is one Sign-in-with-ChatGPT OAuth session. id is the
// connection id an llm_profiles row points to via chatgpt_connection_id;
// "default" is the connection every install had before per-profile
// connections existed. AccessToken and RefreshToken are encrypted at rest
// (secrets.go); the rest is non-sensitive OAuth bookkeeping.
type ChatGPTConnection struct {
	ID           string
	HostID       string
	ClientID     string
	Subject      string
	Email        string
	IDToken      string
	AccessToken  string
	RefreshToken string
	Scopes       []string
	ExpiresAt    int64
	// Version is the row's optimistic-concurrency counter, as last read by
	// ChatGPTConnectionContext (0 for a connection that has never been saved).
	// SaveChatGPTConnectionContext checks it against the stored value and
	// returns ErrChatGPTConnectionStale when they no longer match.
	Version int
	// LegacyMigrated marks that the pre-migration chatgpt-auth.json file has
	// already been checked and imported if present. Durable, unlike "tokens
	// are empty": a connection that is legitimately disconnected also has
	// empty tokens, and must not re-trigger the legacy import.
	LegacyMigrated bool
}

func normalizeChatGPTConnectionID(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return "default"
	}
	return id
}

// ChatGPTConnection loads one connection's stored OAuth state. Returns
// (nil, nil) when the connection has never been saved: a fresh,
// not-yet-signed-in state, not an error.
func (d *DB) ChatGPTConnection(id string) (*ChatGPTConnection, error) {
	return d.ChatGPTConnectionContext(context.Background(), id)
}

func (d *DB) ChatGPTConnectionContext(ctx context.Context, id string) (*ChatGPTConnection, error) {
	id = normalizeChatGPTConnectionID(id)
	var c ChatGPTConnection
	var scopes string
	err := d.QueryRowContext(ctx, `
		SELECT id, host_id, client_id, subject, email, id_token, access_token, refresh_token, scopes, expires_at, version, legacy_migrated
		FROM chatgpt_connections WHERE id = $1`, id).
		Scan(&c.ID, &c.HostID, &c.ClientID, &c.Subject, &c.Email, &c.IDToken, &c.AccessToken, &c.RefreshToken, &scopes, &c.ExpiresAt, &c.Version, &c.LegacyMigrated)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if c.AccessToken, err = openSecret(colChatGPTAccess, c.AccessToken); err != nil {
		return nil, err
	}
	if c.RefreshToken, err = openSecret(colChatGPTRefresh, c.RefreshToken); err != nil {
		return nil, err
	}
	if scopes != "" {
		c.Scopes = strings.Fields(scopes)
	}
	return &c, nil
}

// SaveChatGPTConnection upserts one connection's full OAuth state.
func (d *DB) SaveChatGPTConnection(c *ChatGPTConnection) error {
	return d.SaveChatGPTConnectionContext(context.Background(), c)
}

// SaveChatGPTConnectionContext upserts one connection's full OAuth state,
// guarded by c.Version (the version the caller last read, 0 for a connection
// it has never loaded). The write only lands when the stored row is still at
// that version — otherwise another replica saved first, and this call returns
// ErrChatGPTConnectionStale without touching the row; the caller must reload
// and retry rather than clobber the newer state. On success c.Version is
// updated to the row's new version.
func (d *DB) SaveChatGPTConnectionContext(ctx context.Context, c *ChatGPTConnection) error {
	id := normalizeChatGPTConnectionID(c.ID)
	access, err := sealSecret(colChatGPTAccess, c.AccessToken)
	if err != nil {
		return err
	}
	refresh, err := sealSecret(colChatGPTRefresh, c.RefreshToken)
	if err != nil {
		return err
	}
	var newVersion int
	err = d.QueryRowContext(ctx, `
		INSERT INTO chatgpt_connections (id, host_id, client_id, subject, email, id_token, access_token, refresh_token, scopes, expires_at, legacy_migrated, version, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 1, now())
		ON CONFLICT (id) DO UPDATE SET
			host_id = EXCLUDED.host_id,
			client_id = EXCLUDED.client_id,
			subject = EXCLUDED.subject,
			email = EXCLUDED.email,
			id_token = EXCLUDED.id_token,
			access_token = EXCLUDED.access_token,
			refresh_token = EXCLUDED.refresh_token,
			scopes = EXCLUDED.scopes,
			expires_at = EXCLUDED.expires_at,
			legacy_migrated = EXCLUDED.legacy_migrated,
			version = chatgpt_connections.version + 1,
			updated_at = now()
		WHERE chatgpt_connections.version = $12
		RETURNING version`,
		id, c.HostID, c.ClientID, c.Subject, c.Email, c.IDToken, access, refresh, strings.Join(c.Scopes, " "), c.ExpiresAt, c.LegacyMigrated, c.Version).
		Scan(&newVersion)
	if err == sql.ErrNoRows {
		return ErrChatGPTConnectionStale
	}
	if err != nil {
		return err
	}
	c.Version = newVersion
	return nil
}

// DeleteChatGPTConnection removes a connection's row entirely (tests and
// cleanup only; a real disconnect keeps the row and just clears its tokens,
// see chatgptauth.Manager.Disconnect).
func (d *DB) DeleteChatGPTConnection(id string) error {
	_, err := d.Exec(`DELETE FROM chatgpt_connections WHERE id = $1`, normalizeChatGPTConnectionID(id))
	return err
}
