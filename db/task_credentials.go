package db

import (
	"context"
	"database/sql"
	"errors"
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
	ID        int64     `json:"id"`
	TaskID    int64     `json:"task_id"`
	Domain    string    `json:"domain"`
	Username  string    `json:"username"`
	Password  string    `json:"password"`
	Source    string    `json:"source"` // "user" | "agent"
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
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
	// PreserveSource keeps the stored row's source when an update targets an
	// existing account (main-agent operator updates), while a new row still takes
	// Source. Worker writes leave it false so a guessed password can never promote
	// an agent-recorded account into a predefined operator account.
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
	if in.Source != "user" && !in.PreserveSource {
		return upsertTaskCredential(context.Background(), d, taskID, in)
	}
	tx, err := d.Begin()
	if err != nil {
		return TaskCredential{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockTaskForEpochs(tx, taskID); err != nil {
		return TaskCredential{}, err
	}
	c, err := upsertTaskCredential(context.Background(), tx, taskID, in)
	if err != nil {
		return TaskCredential{}, err
	}
	// Source-preserving main-agent writes keep an existing operator row's
	// source=user; reset persisted epochs whenever the resulting row is an
	// operator credential. New agent-created rows and worker writes stay agent
	// and leave the epochs alone.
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

func upsertTaskCredential(ctx context.Context, q sqlExecQuerier, taskID int64, in TaskCredentialInput) (TaskCredential, error) {
	in, err := in.normalize()
	if err != nil {
		return TaskCredential{}, err
	}
	pass, err := sealSecret(colCredPass, in.Password)
	if err != nil {
		return TaskCredential{}, err
	}
	var c TaskCredential
	query := `
		INSERT INTO task_credentials (task_id, domain, username, password, source, note)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (task_id, domain, username) DO UPDATE
		SET password = EXCLUDED.password,
		    source   = CASE WHEN $7 THEN task_credentials.source ELSE EXCLUDED.source END,
		    note     = CASE WHEN EXCLUDED.note = '' THEN task_credentials.note ELSE EXCLUDED.note END,
		    updated_at = now()
		RETURNING id, task_id, domain, username, password, source, note, created_at, updated_at`
	if in.Source == "agent" && !in.PreserveSource {
		// An agent may fill an empty-password operator placeholder or update an
		// agent-recorded account, but must never overwrite a populated
		// operator-provided credential. Main-agent PreserveSource updates are
		// explicit operator actions and use the source-preserving query above.
		query = `
		INSERT INTO task_credentials (task_id, domain, username, password, source, note)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (task_id, domain, username) DO UPDATE
		SET password = EXCLUDED.password,
		    source   = EXCLUDED.source,
		    note     = CASE WHEN EXCLUDED.note = '' THEN task_credentials.note ELSE EXCLUDED.note END,
		    updated_at = now()
		WHERE task_credentials.source <> 'user' OR task_credentials.password = ''
		RETURNING id, task_id, domain, username, password, source, note, created_at, updated_at`
	}
	args := []any{taskID, in.Domain, in.Username, pass, in.Source, in.Note, in.PreserveSource}
	if in.Source == "agent" && !in.PreserveSource {
		args = args[:6]
	}
	err = q.QueryRowContext(ctx, query, args...).
		Scan(&c.ID, &c.TaskID, &c.Domain, &c.Username, &c.Password, &c.Source, &c.Note, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		if in.Source == "agent" && !in.PreserveSource && errors.Is(err, sql.ErrNoRows) {
			return TaskCredential{}, ErrTaskCredentialProtected
		}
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
		if c.Password, err = openSecret(colCredPass, c.Password); err != nil {
			return nil, err
		}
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

// TaskCredentialsContext lists a task's credentials with a caller-supplied
// context so a cancelled turn or chat stops waiting on the database.
func (s *ExplorationStore) TaskCredentialsContext(ctx context.Context, taskID int64) ([]TaskCredential, error) {
	return s.db.TaskCredentialsContext(ctx, taskID)
}
