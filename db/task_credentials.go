package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// TaskCredential is a per-task test account (#3): either declared by the user at
// task creation (source=user, e.g. a program-provided alias account) or registered
// by the agent itself and recorded so it is not forgotten (source=agent).
//
// Passwords are encrypted at rest (secrets.go) and masked by the HTTP API; the
// agent tools read them decrypted. Anything injected into agent context transits to the LLM
// provider, so only dedicated test accounts belong here.
type TaskCredential struct {
	ID        int64        `json:"id"`
	TaskID    int64        `json:"task_id"`
	Domain    string       `json:"domain"`
	Username  string       `json:"username"`
	Password  string       `json:"password"`
	Secrets   []TaskSecret `json:"secrets,omitempty"` // every secret, when there is more than a password
	Source    string       `json:"source"`            // "user" | "agent"
	Note      string       `json:"note,omitempty"`
	CreatedAt time.Time    `json:"created_at"`
	UpdatedAt time.Time    `json:"updated_at"`
}

// TaskCredentialInput validates and normalizes one upsert. Empty username or
// domain is rejected; an empty password is allowed only for source=user (the
// "agent generates and records it later" mode from #3).
type TaskCredentialInput struct {
	Domain   string
	Username string
	Password string // the value of the secret, whatever its kind
	Source   string
	Note     string

	SecretKind string // one of TaskSecretKinds; empty means a password
	SPN        string
	ExpiresAt  *time.Time
	// PreserveSource lets the main agent update an operator-provided account on
	// the operator's behalf, keeping the row and secret source operator-owned.
	// Worker writes leave it false so a guessed secret can never promote or
	// overwrite an operator credential.
	PreserveSource bool
}

var (
	ErrTaskCredentialInvalid   = errors.New("credential domain and username are required")
	ErrTaskCredentialProtected = errors.New("cannot overwrite operator-provided credential")
)

func (in TaskCredentialInput) normalize() (TaskCredentialInput, error) {
	in.Domain = strings.TrimSpace(in.Domain)
	in.Username = strings.TrimSpace(in.Username)
	in.Password = strings.TrimSpace(in.Password)
	in.Note = strings.TrimSpace(in.Note)
	if in.Source != "agent" {
		in.Source = "user"
	}
	if in.Domain == "" || in.Username == "" {
		return in, ErrTaskCredentialInvalid
	}
	if in.Password == "" && in.Source == "agent" {
		return in, errors.New("agent-recorded credentials need the password that was set")
	}
	if err := in.normalizeSecret(); err != nil {
		return in, fmt.Errorf("%w: %w", ErrTaskSecretInvalid, err)
	}
	return in, nil
}

// UpsertTaskCredential inserts or updates the (task, domain, username) entry: an
// agent re-registering the same account overwrites the password in place instead
// of piling up a second row. Updating a user credential also resets persisted
// coverage epochs atomically because an in-place update preserves the row ID.
func (d *DB) UpsertTaskCredential(taskID int64, in TaskCredentialInput) (TaskCredential, error) {
	in, err := in.normalize()
	if err != nil {
		return TaskCredential{}, err
	}
	// The row is read and sealed again: see CreateTaskWithContext for a key rotation
	// that runs at the same time.
	secretKeyMu.RLock()
	defer secretKeyMu.RUnlock()
	tx, err := d.Begin()
	if err != nil {
		return TaskCredential{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	// For an agent too: the row of a new account refers to the task, and an operator who
	// saves the same account has the task locked and waits for that row.
	if err := lockTaskForEpochs(tx, taskID); err != nil {
		return TaskCredential{}, err
	}
	c, err := upsertTaskCredential(context.Background(), tx, taskID, in)
	if err != nil {
		return TaskCredential{}, err
	}
	// A write that leaves the row operator-owned resets persisted coverage epochs,
	// including a source-preserving main-agent update whose incoming Source is agent.
	if c.Source == "user" {
		if err := deleteCoverageEpochs(tx, taskID); err != nil {
			return TaskCredential{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return TaskCredential{}, err
	}
	return c, nil
}

// upsertTaskCredential adds one secret to an account inside the transaction q. The row is
// locked while its secrets are merged, so that two writers never lose one.
func upsertTaskCredential(ctx context.Context, q sqlExecQuerier, taskID int64, in TaskCredentialInput) (TaskCredential, error) {
	in, err := in.normalize()
	if err != nil {
		return TaskCredential{}, err
	}
	// The row is found or made and locked by one statement: a delete between two would
	// lose the secret. It also takes the table lock that a key rotation waits for.
	var c TaskCredential
	var sealed string
	if err := q.QueryRowContext(ctx, `
		INSERT INTO task_credentials AS c (task_id, domain, username, source) VALUES ($1, $2, $3, $4)
		ON CONFLICT (task_id, domain, username) DO UPDATE SET source = c.source
		RETURNING id, password, source, note`,
		taskID, in.Domain, in.Username, in.Source).Scan(&c.ID, &sealed, &c.Source, &c.Note); err != nil {
		return TaskCredential{}, err
	}
	stored, err := openSecret(colCredPass, sealed)
	if err != nil {
		return TaskCredential{}, err
	}
	// An agent may fill an empty-password operator placeholder or update an
	// agent-recorded secret, but must never overwrite a populated
	// operator-provided one.
	secrets, err := withSecret(unpackTaskSecrets(stored, c.Source), in, c.Source)
	if err != nil {
		return TaskCredential{}, err
	}
	// The account stays the operator's, with the operator's note, as long as it holds
	// one secret of theirs or waits for the password they asked for: the note of such an
	// account is shown as their words.
	source, note := in.Source, in.Note
	if in.Source == "agent" && (c.Source == "user" && in.SecretKind != SecretPassword ||
		slices.ContainsFunc(secrets, func(s TaskSecret) bool { return s.Source != "agent" })) {
		source, note = "user", ""
	}
	if note == "" && (source == "agent" || c.Source == "user") { // what an agent noted is no word of the operator
		note = c.Note
	}
	text, err := packTaskSecrets(secrets)
	if err != nil {
		return TaskCredential{}, err
	}
	if sealed, err = sealSecret(colCredPass, text); err != nil {
		return TaskCredential{}, err
	}
	if err := q.QueryRowContext(ctx, `
		UPDATE task_credentials SET password = $2, source = $3, note = $4, updated_at = now()
		WHERE id = $1
		RETURNING task_id, domain, username, source, note, created_at, updated_at`,
		c.ID, sealed, source, note).
		Scan(&c.TaskID, &c.Domain, &c.Username, &c.Source, &c.Note, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return TaskCredential{}, err
	}
	c.setSecrets(secrets)
	return c, nil
}

// TaskCredentials lists a task's credentials, oldest first (the user-declared
// ones keep their position ahead of agent-discovered ones).
func (d *DB) TaskCredentials(taskID int64) ([]TaskCredential, error) {
	return d.TaskCredentialsContext(context.Background(), taskID)
}

func (d *DB) TaskCredentialsContext(ctx context.Context, taskID int64) ([]TaskCredential, error) {
	rows, err := d.QueryContext(ctx, `
		SELECT id, task_id, domain, username, password, source, note, created_at, updated_at
		FROM task_credentials WHERE task_id = $1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskCredential
	for rows.Next() {
		var c TaskCredential
		if err := rows.Scan(&c.ID, &c.TaskID, &c.Domain, &c.Username, &c.Password, &c.Source, &c.Note, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		text, err := openSecret(colCredPass, c.Password)
		if err != nil {
			return nil, err
		}
		c.setSecrets(unpackTaskSecrets(text, c.Source))
		out = append(out, c)
	}
	return out, rows.Err()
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
	if source == "user" {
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

func (s *ExplorationStore) TaskCredentialsContext(ctx context.Context, taskID int64) ([]TaskCredential, error) {
	return s.db.TaskCredentialsContext(ctx, taskID)
}
