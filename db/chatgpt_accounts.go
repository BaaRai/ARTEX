package db

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ChatGPTAccount identifies one issued client and its validated ID-token subject.
// Callers must validate the ID token before passing Subject to CreateChatGPTAccount.
type ChatGPTAccount struct {
	ID       int64  `json:"id"`
	ClientID string `json:"client_id"`
	Subject  string `json:"subject"`
	Label    string `json:"label"`
	Email    string `json:"email"`
	Version  int64  `json:"version"`
}

// ChatGPTTokens is intentionally excluded from JSON serialization.
type ChatGPTTokens struct {
	AccessToken  string     `json:"-"`
	RefreshToken string     `json:"-"`
	IDToken      string     `json:"-"`
	ExpiresAt    *time.Time `json:"-"`
	Scope        string     `json:"-"`
	TokenType    string     `json:"-"`
}

// ChatGPTHostID returns a stable opaque identifier kept in the host's private
// application directory. It is not an authentication credential.
func ChatGPTHostID(dir string) (string, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "chatgpt-host-id")
	read := func() (string, error) {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		s := strings.TrimSpace(string(b))
		if len(s) != 45 || !strings.HasPrefix(s, "urn:uuid:") || s[17] != '-' || s[22] != '-' || s[27] != '-' || s[32] != '-' {
			return "", errors.New("invalid ChatGPT host ID")
		}
		v, err := hex.DecodeString(strings.ReplaceAll(s[9:], "-", ""))
		if err != nil || len(v) != 16 || v[6]>>4 != 4 || v[8]>>6 != 2 || s != strings.ToLower(s) {
			return "", errors.New("invalid ChatGPT host ID")
		}
		return s, nil
	}
	if id, err := read(); err == nil {
		return id, nil
	} else if !os.IsNotExist(err) {
		return "", err
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	uuid := fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
	f, err := os.CreateTemp(dir, ".chatgpt-host-id-*")
	if err != nil {
		return "", err
	}
	temp := f.Name()
	defer os.Remove(temp)
	if err = f.Chmod(0600); err == nil {
		_, err = f.WriteString(uuid)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return "", err
	}
	if err = os.Link(temp, path); err != nil && !os.IsExist(err) {
		return "", err
	}
	return read()
}

func (d *DB) CreateChatGPTAccount(ctx context.Context, clientID, validatedSubject, label, email string) (ChatGPTAccount, error) {
	var a ChatGPTAccount
	if strings.TrimSpace(clientID) == "" || strings.TrimSpace(validatedSubject) == "" || strings.TrimSpace(label) == "" {
		return a, errors.New("client ID, validated subject and label are required")
	}
	err := d.QueryRowContext(ctx, `INSERT INTO chatgpt_accounts(client_id,subject,label,email) VALUES($1,$2,$3,$4) RETURNING id,client_id,subject,label,email,version`, clientID, validatedSubject, label, email).Scan(&a.ID, &a.ClientID, &a.Subject, &a.Label, &a.Email, &a.Version)
	return a, err
}

func (d *DB) ListChatGPTAccounts(ctx context.Context) ([]ChatGPTAccount, error) {
	rows, err := d.QueryContext(ctx, `SELECT id,client_id,subject,label,email,version FROM chatgpt_accounts ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []ChatGPTAccount
	for rows.Next() {
		var a ChatGPTAccount
		if err = rows.Scan(&a.ID, &a.ClientID, &a.Subject, &a.Label, &a.Email, &a.Version); err != nil {
			return nil, err
		}
		result = append(result, a)
	}
	return result, rows.Err()
}

func readChatGPTTokens(ctx context.Context, tx *sql.Tx, id int64) (ChatGPTAccount, ChatGPTTokens, error) {
	var a ChatGPTAccount
	var t ChatGPTTokens
	var access, refresh, identity string
	err := tx.QueryRowContext(ctx, `SELECT id,client_id,subject,label,email,version,access_token,refresh_token,id_token,expires_at,scope,token_type FROM chatgpt_accounts WHERE id=$1 FOR UPDATE`, id).Scan(&a.ID, &a.ClientID, &a.Subject, &a.Label, &a.Email, &a.Version, &access, &refresh, &identity, &t.ExpiresAt, &t.Scope, &t.TokenType)
	if err != nil {
		return a, t, err
	}
	for _, v := range []string{access, refresh, identity} {
		if v != "" && !isEncrypted(v) {
			return a, t, errors.New("unsealed ChatGPT token")
		}
	}
	if t.AccessToken, err = openSecret(colChatGPTAccess, access); err != nil {
		return a, t, err
	}
	if t.RefreshToken, err = openSecret(colChatGPTRefresh, refresh); err != nil {
		return a, t, err
	}
	t.IDToken, err = openSecret(colChatGPTID, identity)
	return a, t, err
}

// WithChatGPTTokens locks the registration across processes for the entire callback,
// including any refresh request. Return replacement tokens to atomically rotate or
// clear credentials; return nil to leave them unchanged. Do not call this recursively.
// Before replacing tokens after reauthorization, callers must validate the new ID
// token and ensure its subject matches the account supplied to the callback.
func (d *DB) WithChatGPTTokens(ctx context.Context, id int64, fn func(ChatGPTAccount, ChatGPTTokens) (*ChatGPTTokens, error)) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	a, t, err := readChatGPTTokens(ctx, tx, id)
	if err != nil {
		return err
	}
	next, err := fn(a, t)
	if err != nil {
		return err
	}
	if next != nil {
		access, err := sealSecret(colChatGPTAccess, next.AccessToken)
		if err != nil {
			return err
		}
		refresh, err := sealSecret(colChatGPTRefresh, next.RefreshToken)
		if err != nil {
			return err
		}
		identity, err := sealSecret(colChatGPTID, next.IDToken)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE chatgpt_accounts SET access_token=$1,refresh_token=$2,id_token=$3,expires_at=$4,scope=$5,token_type=$6,version=version+1 WHERE id=$7`, access, refresh, identity, next.ExpiresAt, next.Scope, next.TokenType, id)
		if err != nil {
			return fmt.Errorf("save ChatGPT tokens: %w", err)
		}
	}
	return tx.Commit()
}

// ErrChatGPTRegistrationChanged indicates that the expected registration version
// or validated identity no longer matches the row being reauthorized.
var ErrChatGPTRegistrationChanged = errors.New("ChatGPT registration changed")

// SaveChatGPTRegistration atomically creates a registration (ID zero) or
// reauthorizes an existing one. The caller must validate the ID token and
// supply its subject and the issued client ID. On update, ID, Version, ClientID
// and Subject must match the existing row. Token values are never returned in
// the account record or serialized to JSON.
func (d *DB) SaveChatGPTRegistration(ctx context.Context, a ChatGPTAccount, tokens ChatGPTTokens) (ChatGPTAccount, error) {
	if strings.TrimSpace(a.ClientID) == "" || strings.TrimSpace(a.Subject) == "" || strings.TrimSpace(a.Label) == "" {
		return ChatGPTAccount{}, errors.New("client ID, validated subject and label are required")
	}
	if tokens.IDToken == "" {
		return ChatGPTAccount{}, errors.New("validated ID token is required")
	}
	if tokens.AccessToken == "" {
		for _, scope := range strings.Fields(tokens.Scope) {
			if scope == "chatgpt.tokens.use.direct" {
				return ChatGPTAccount{}, errors.New("access token is required for direct plan scope")
			}
		}
	}
	access, err := sealSecret(colChatGPTAccess, tokens.AccessToken)
	if err != nil {
		return ChatGPTAccount{}, err
	}
	refresh, err := sealSecret(colChatGPTRefresh, tokens.RefreshToken)
	if err != nil {
		return ChatGPTAccount{}, err
	}
	identity, err := sealSecret(colChatGPTID, tokens.IDToken)
	if err != nil {
		return ChatGPTAccount{}, err
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return ChatGPTAccount{}, err
	}
	defer tx.Rollback()
	if a.ID == 0 {
		err = tx.QueryRowContext(ctx, `INSERT INTO chatgpt_accounts(client_id,subject,label,email,access_token,refresh_token,id_token,expires_at,scope,token_type) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id,version`, a.ClientID, a.Subject, a.Label, a.Email, access, refresh, identity, tokens.ExpiresAt, tokens.Scope, tokens.TokenType).Scan(&a.ID, &a.Version)
	} else {
		var client, subject string
		var version int64
		err = tx.QueryRowContext(ctx, `SELECT client_id,subject,version FROM chatgpt_accounts WHERE id=$1 FOR UPDATE`, a.ID).Scan(&client, &subject, &version)
		if err == nil && (client != a.ClientID || subject != a.Subject || version != a.Version) {
			return ChatGPTAccount{}, ErrChatGPTRegistrationChanged
		}
		if err == nil {
			err = tx.QueryRowContext(ctx, `UPDATE chatgpt_accounts SET label=$1,email=$2,access_token=$3,refresh_token=$4,id_token=$5,expires_at=$6,scope=$7,token_type=$8,version=version+1 WHERE id=$9 RETURNING version`, a.Label, a.Email, access, refresh, identity, tokens.ExpiresAt, tokens.Scope, tokens.TokenType, a.ID).Scan(&a.Version)
		}
	}
	if err != nil {
		return ChatGPTAccount{}, err
	}
	if err = tx.Commit(); err != nil {
		return ChatGPTAccount{}, err
	}
	return a, nil
}
