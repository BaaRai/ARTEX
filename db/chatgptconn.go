package db

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"strings"
)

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
		SELECT id, host_id, client_id, subject, email, id_token, access_token, refresh_token, scopes, expires_at
		FROM chatgpt_connections WHERE id = $1`, id).
		Scan(&c.ID, &c.HostID, &c.ClientID, &c.Subject, &c.Email, &c.IDToken, &c.AccessToken, &c.RefreshToken, &scopes, &c.ExpiresAt)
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
	_, err = d.ExecContext(ctx, `
		INSERT INTO chatgpt_connections (id, host_id, client_id, subject, email, id_token, access_token, refresh_token, scopes, expires_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now())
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
			updated_at = now()`,
		id, c.HostID, c.ClientID, c.Subject, c.Email, c.IDToken, access, refresh, strings.Join(c.Scopes, " "), c.ExpiresAt)
	return err
}

// DeleteChatGPTConnection removes a connection's row entirely (tests and
// cleanup only; a real disconnect keeps the row and just clears its tokens,
// see chatgptauth.Manager.Disconnect).
func (d *DB) DeleteChatGPTConnection(id string) error {
	_, err := d.Exec(`DELETE FROM chatgpt_connections WHERE id = $1`, normalizeChatGPTConnectionID(id))
	return err
}
