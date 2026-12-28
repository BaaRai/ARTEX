package db

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// TaskCredential is a per-task secret (#3, #766): declared by the user at task
// creation (source=user), registered by the agent on the target (source=agent),
// or recovered from the target (source=target). A target-supplied secret is for
// that row's domain only. It is not a credential to replay at an identity
// provider, a cloud API, or a package index.
//
// Passwords are encrypted at rest (secrets.go) and masked by the HTTP API.
// Agent-facing projections omit recovered secret values; explicit legacy test
// account reads can send those test-account passwords to the model provider.
type TaskCredential struct {
	ID           int64     `json:"id"`
	TaskID       int64     `json:"task_id"`
	Domain       string    `json:"domain"`
	Username     string    `json:"username"`
	Password     string    `json:"password"`
	Source       string    `json:"source"` // TaskCredentialSourceUser | Agent | Target
	SecretSource string    `json:"-"`      // writer of the currently stored secret; differs after an agent fills an operator placeholder
	Note         string    `json:"note,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// TaskCredentialInput validates and normalizes one upsert. Empty username or
// domain is rejected; an empty password is allowed only for source=user (the
// "agent generates and records it later" mode from #3).
type TaskCredentialInput struct {
	Domain   string
	Username string
	Password string
	Source   string
	Note     string
}

const (
	TaskCredentialSourceUser   = "user"
	TaskCredentialSourceAgent  = "agent"
	TaskCredentialSourceTarget = "target"
)

var ErrTaskCredentialInvalid = errors.New("credential domain and username are required")

// ErrTaskCredentialKept is returned when a write is refused and the stored row
// is left as it was. The returned credential is that stored row, with the
// password decrypted. Operator protection is unchanged: the caller is told the
// save did not happen instead of receiving a success for the old password.
var ErrTaskCredentialKept = errors.New("not saved: an operator-declared account was left unchanged")

// ErrTaskCredentialProtected is the upstream name for a refused credential write.
var ErrTaskCredentialProtected = ErrTaskCredentialKept

func normalizeTaskCredentialSource(s string) string {
	switch s {
	case TaskCredentialSourceAgent, TaskCredentialSourceTarget:
		return s
	default:
		return TaskCredentialSourceUser
	}
}

// AgentWrittenCredentialSource is true for rows the agent stored, including
// secrets recovered from the target. Those are framed together, away from
// operator-declared accounts.
func AgentWrittenCredentialSource(s string) bool {
	return s == TaskCredentialSourceAgent || s == TaskCredentialSourceTarget
}

// CredentialSecretNeedsFraming reports whether the stored secret was written by
// the agent or recovered from the target. Row ownership stays separate: an
// operator placeholder filled by the agent keeps source=user while its secret
// must still travel inside the data envelope.
func CredentialSecretNeedsFraming(source, secretSource string) bool {
	if secretSource == "" {
		secretSource = source
	}
	return AgentWrittenCredentialSource(secretSource)
}

func (in TaskCredentialInput) normalize() (TaskCredentialInput, error) {
	in.Domain = strings.TrimSpace(in.Domain)
	in.Username = strings.TrimSpace(in.Username)
	in.Password = strings.TrimSpace(in.Password)
	in.Note = strings.TrimSpace(in.Note)
	in.Source = normalizeTaskCredentialSource(in.Source)
	if in.Domain == "" || in.Username == "" {
		return in, ErrTaskCredentialInvalid
	}
	if in.Password == "" && in.Source != TaskCredentialSourceUser {
		return in, errors.New("agent-recorded credentials need the password that was set")
	}
	return in, nil
}

// credentialUpdateAllowed reports whether an incoming write may replace the
// stored row. Operator passwords stay put. An operator row with no secret yet
// is the "register this account" placeholder, so the agent may fill it. Once
// the agent has filled it, that agent may rotate the secret it supplied while
// the row and its note stay operator-owned. A target observation may not fill
// or replace an operator row. The stored password is ciphertext, so emptiness
// is passed in after decryption.
func credentialUpdateAllowed(storedSource, storedSecretSource, storedPassword, incomingSource string) bool {
	if incomingSource == TaskCredentialSourceUser || storedSource != TaskCredentialSourceUser {
		return true
	}
	if incomingSource != TaskCredentialSourceAgent {
		return false
	}
	if storedSecretSource == "" {
		storedSecretSource = storedSource
	}
	return storedSecretSource == TaskCredentialSourceAgent || storedPassword == ""
}

// credentialStoredSource is the source written when an update is allowed.
// An operator row stays operator-sourced after the agent fills its password.
func credentialStoredSource(stored, incoming string) string {
	if stored == TaskCredentialSourceUser {
		return TaskCredentialSourceUser
	}
	return incoming
}

// credentialStoredNote is the note written when an update is allowed.
// Filling an operator placeholder records the password only. The operator's
// note stays, so an agent note is not later shown as something the operator wrote.
// An empty note preserves the stored note only when ownership stays the same.
// A change of source must not attribute the previous source's note to the new one.
func credentialStoredNote(storedSource, incomingSource, storedNote, incomingNote string) string {
	if storedSource == TaskCredentialSourceUser && incomingSource != TaskCredentialSourceUser {
		return storedNote
	}
	if storedSource == incomingSource && incomingNote == "" {
		return storedNote
	}
	return incomingNote
}

func decryptCredentialSecret(legacy, target string) (string, error) {
	if target != "" {
		return openSecret(colCredTarget, target)
	}
	return openSecret(colCredPass, legacy)
}

func credentialWriteToken() (string, error) {
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(token[:]), nil
}

// UpsertTaskCredential inserts or updates the (task, domain, username) entry: an
// agent re-registering the same account overwrites the password in place instead
// of piling up a second row. Updating a user credential also resets persisted
// coverage epochs atomically because an in-place update preserves the row ID.
func (d *DB) UpsertTaskCredential(taskID int64, in TaskCredentialInput) (TaskCredential, error) {
	ctx := context.Background()
	secretKeyMu.RLock()
	defer secretKeyMu.RUnlock()
	tx, err := d.Begin()
	if err != nil {
		return TaskCredential{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockTaskForEpochs(tx, taskID); err != nil {
		return TaskCredential{}, err
	}
	if _, err := tx.ExecContext(ctx, `LOCK TABLE task_credentials IN ROW EXCLUSIVE MODE`); err != nil {
		return TaskCredential{}, err
	}
	c, err := upsertTaskCredential(ctx, tx, taskID, in)
	if err != nil {
		return c, err
	}
	// An agent filling a placeholder keeps the operator as the row owner.
	if c.SecretSource == TaskCredentialSourceUser {
		if err := deleteCoverageEpochs(tx, taskID); err != nil {
			return TaskCredential{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return TaskCredential{}, err
	}
	return c, nil
}

func upsertTaskCredential(ctx context.Context, q sqlExecQuerier, taskID int64, in TaskCredentialInput) (TaskCredential, error) {
	in, err := in.normalize()
	if err != nil {
		return TaskCredential{}, err
	}
	writeToken, err := credentialWriteToken()
	if err != nil {
		return TaskCredential{}, err
	}
	legacySecret, targetSecret := "", ""
	if in.Source == TaskCredentialSourceTarget {
		targetSecret, err = sealSecret(colCredTarget, in.Password)
		if err != nil {
			return TaskCredential{}, err
		}
	} else {
		legacySecret, err = sealSecret(colCredPass, in.Password)
		if err != nil {
			return TaskCredential{}, err
		}
	}
	var c TaskCredential
	storedTargetSecret := ""
	err = q.QueryRowContext(ctx, `
		INSERT INTO task_credentials (task_id, domain, username, password, target_secret, secret_write_token, source, secret_source, note)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (task_id, domain, username) DO NOTHING
		RETURNING id, task_id, domain, username, password, target_secret, source, secret_source, note, created_at, updated_at`,
		taskID, in.Domain, in.Username, legacySecret, targetSecret, writeToken, in.Source, in.Source, in.Note).
		Scan(&c.ID, &c.TaskID, &c.Domain, &c.Username, &c.Password, &storedTargetSecret, &c.Source, &c.SecretSource, &c.Note, &c.CreatedAt, &c.UpdatedAt)
	if err == nil {
		c.Password = in.Password
		return c, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return TaskCredential{}, err
	}
	err = q.QueryRowContext(ctx, `SELECT id, task_id, domain, username, password, target_secret, source, secret_source, note, created_at, updated_at
		FROM task_credentials WHERE task_id=$1 AND domain=$2 AND username=$3 FOR UPDATE`,
		taskID, in.Domain, in.Username).
		Scan(&c.ID, &c.TaskID, &c.Domain, &c.Username, &c.Password, &storedTargetSecret, &c.Source, &c.SecretSource, &c.Note, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return TaskCredential{}, err
	}
	if in.Source != TaskCredentialSourceUser {
		plain, err := decryptCredentialSecret(c.Password, storedTargetSecret)
		if err != nil {
			return TaskCredential{}, err
		}
		if !credentialUpdateAllowed(c.Source, c.SecretSource, plain, in.Source) {
			c.Password = plain
			return c, ErrTaskCredentialKept
		}
	}
	note := credentialStoredNote(c.Source, in.Source, c.Note, in.Note)
	source := credentialStoredSource(c.Source, in.Source)
	err = q.QueryRowContext(ctx, `UPDATE task_credentials
		SET password=$2, target_secret=$3, secret_write_token=$4, source=$5, secret_source=$6, note=$7, updated_at=now()
		WHERE id=$1
		RETURNING id, task_id, domain, username, password, target_secret, source, secret_source, note, created_at, updated_at`,
		c.ID, legacySecret, targetSecret, writeToken, source, in.Source, note).
		Scan(&c.ID, &c.TaskID, &c.Domain, &c.Username, &c.Password, &storedTargetSecret, &c.Source, &c.SecretSource, &c.Note, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return TaskCredential{}, err
	}
	c.Password = in.Password
	return c, nil
}

// TaskCredentials lists a task's credentials, oldest first (the user-declared
// ones keep their position ahead of agent-discovered ones).
func (d *DB) TaskCredentials(taskID int64) ([]TaskCredential, error) {
	return d.TaskCredentialsContext(context.Background(), taskID)
}

func (d *DB) TaskCredentialsContext(ctx context.Context, taskID int64) ([]TaskCredential, error) {
	rows, err := d.QueryContext(ctx, `
		SELECT id, task_id, domain, username, password, target_secret, source, secret_source, note, created_at, updated_at
		FROM task_credentials WHERE task_id = $1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskCredential
	for rows.Next() {
		var c TaskCredential
		var targetSecret string
		if err := rows.Scan(&c.ID, &c.TaskID, &c.Domain, &c.Username, &c.Password, &targetSecret, &c.Source, &c.SecretSource, &c.Note, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		if c.Password, err = decryptCredentialSecret(c.Password, targetSecret); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// TaskCredentialProjection describes a credential for agent-facing displays.
// Target-origin secrets and their notes are omitted before decryption. General
// overviews also omit legacy passwords; explicit test-account reads may retain
// the pre-existing legacy password behavior.
type TaskCredentialProjection struct {
	ID           int64
	Domain       string
	Username     string
	Source       string
	SecretSource string
	Note         string
	HasPassword  bool
	Password     string `json:"-"`
}

func (d *DB) taskCredentialProjections(taskID int64, includeLegacyPassword bool) ([]TaskCredentialProjection, error) {
	rows, err := d.Query(`
		SELECT id, domain, username,
			CASE WHEN $2 AND source <> 'target' AND secret_source <> 'target' AND target_secret = '' THEN password ELSE '' END,
			source, secret_source,
			CASE WHEN source = 'target' OR secret_source = 'target' OR target_secret <> '' THEN '' ELSE note END,
			password <> '' OR target_secret <> ''
		FROM task_credentials WHERE task_id = $1 ORDER BY id`, taskID, includeLegacyPassword)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskCredentialProjection
	for rows.Next() {
		var c TaskCredentialProjection
		if err := rows.Scan(&c.ID, &c.Domain, &c.Username, &c.Password, &c.Source, &c.SecretSource, &c.Note, &c.HasPassword); err != nil {
			return nil, err
		}
		if c.Password != "" {
			c.Password, err = openSecret(colCredPass, c.Password)
			if err != nil {
				return nil, err
			}
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *ExplorationStore) TaskCredentialProjections(taskID int64, includeLegacyPassword bool) ([]TaskCredentialProjection, error) {
	return s.db.taskCredentialProjections(taskID, includeLegacyPassword)
}

// DeleteTaskCredential removes one entry; taskID scopes the delete so a stale
// request cannot cross tasks. Deleting a user credential also resets persisted
// coverage epochs atomically.
func (d *DB) DeleteTaskCredential(taskID, id int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockTaskForEpochs(tx, taskID); err != nil {
		return err
	}
	var source string
	err = tx.QueryRow(`DELETE FROM task_credentials WHERE id = $1 AND task_id = $2 RETURNING source`, id, taskID).Scan(&source)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("credential not found")
	}
	if err != nil {
		return err
	}
	if source == TaskCredentialSourceUser {
		if err := deleteCoverageEpochs(tx, taskID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Thin wrappers on ExplorationStore: the ToolSet already holds the task's
// exploration store, so credential tools need no extra wiring.

func (s *ExplorationStore) UpsertTaskCredential(taskID int64, in TaskCredentialInput) (TaskCredential, error) {
	return s.db.UpsertTaskCredential(taskID, in)
}

func (s *ExplorationStore) TaskCredentials(taskID int64) ([]TaskCredential, error) {
	return s.db.TaskCredentials(taskID)
}
