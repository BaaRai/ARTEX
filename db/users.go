package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
)

// Users, roles, identity-provider links and sessions (migrations 0029_users.sql,
// 0030_users_roles.sql).

// User sources: the only values the users.source CHECK allows.
const (
	UserSourceLocal = "local"
	UserSourceOIDC  = "oidc"
	UserSourceSAML  = "saml"
	UserSourceLDAP  = "ldap"
	UserSourceSCIM  = "scim"
)

// User roles: the only values the users_role_valid CHECK allows.
const (
	RoleAdmin    = "admin"
	RoleReadOnly = "readonly"

	// firstAdminLockKey serializes first-run admin bootstrap (CreateFirstAdmin).
	// Reserved advisory locks:
	//   7337741001 = schema migration (db/db.go)
	//   7337741002 = cross-package test suite (*/testmain_test.go)
	//   7337741003 = company scope mutation (db/companies.go)
	//   7337741004 = finding evidence (db/finding_traffic.go)
	//   7337741010 = finding retests (server/finding_retests.go)
	firstAdminLockKey int64 = 7337741005
)

var (
	ErrUsernameTaken   = errors.New("a user with this username already exists")
	ErrIdentityLinked  = errors.New("this identity is already linked to a user")
	ErrUserInvalid     = errors.New("invalid user")
	ErrUserNotFound    = errors.New("user not found")
	ErrInvalidRole     = errors.New("role must be admin or readonly")
	ErrLastAdmin       = errors.New("cannot remove, disable, or demote the last active admin")
	ErrSessionIDNeeded = errors.New("session id is required")
	// ErrUserDisabled: no session is created for a disabled or missing user.
	ErrUserDisabled = errors.New("user is disabled or does not exist")
	// ErrLastBreakGlass: the last enabled break-glass account cannot be
	// disabled, or no one could sign in when SSO is down.
	ErrLastBreakGlass = errors.New("the last enabled break-glass user cannot be disabled")
)

// Limits the users and user_sessions CHECK constraints enforce; the store
// functions apply them first so a caller gets ErrUserInvalid or a cut value
// instead of a constraint error.
const (
	UsernameMaxChars    = 128 // users_username_limits
	SessionUserAgentMax = 512 // bytes, user_sessions_user_agent_len
	SessionClientIPMax  = 64  // bytes, user_sessions_client_ip_len
)

// ValidRole reports whether role is one of the supported fixed roles.
func ValidRole(role string) bool {
	return role == RoleAdmin || role == RoleReadOnly
}

// validUsername checks a trimmed username against users_username_nonblank,
// users_username_limits, and forbids ':' so web usernames can never collide
// with chat-bridge approver strings (e.g. "telegram:<user_id>").
// TODO(#790): normalise to Unicode NFC once SCIM/LDAP provisioning writes
// usernames (see 0029_users.sql).
func validUsername(username string) error {
	if username == "" {
		return fmt.Errorf("%w: username is required", ErrUserInvalid)
	}
	if utf8.RuneCountInString(username) > UsernameMaxChars {
		return fmt.Errorf("%w: username is longer than %d characters", ErrUserInvalid, UsernameMaxChars)
	}
	if !utf8.ValidString(username) || strings.IndexFunc(username, unicode.IsControl) >= 0 {
		return fmt.Errorf("%w: username contains a control character", ErrUserInvalid)
	}
	if strings.ContainsRune(username, ':') {
		return fmt.Errorf("%w: username must not contain ':'", ErrUserInvalid)
	}
	return nil
}

// ValidateUsername trims username and checks it against the user store rules.
func ValidateUsername(username string) error {
	return validUsername(strings.TrimSpace(username))
}

// cutUTF8 returns s cut to at most max bytes, on a character boundary, as
// valid UTF-8.
func cutUTF8(s string, max int) string {
	s = strings.ToValidUTF8(s, "")
	if len(s) <= max {
		return s
	}
	s = s[:max]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// User is one row of users. PasswordHash is "" when the user has no local
// password (an SSO-only account or an uninitialized install).
type User struct {
	ID           int64      `json:"id"`
	Username     string     `json:"username"`
	DisplayName  string     `json:"display_name"`
	Email        *string    `json:"email,omitempty"`
	PasswordHash string     `json:"-"`
	Source       string     `json:"source"`
	Role         string     `json:"role"`
	IsBreakGlass bool       `json:"is_break_glass"`
	DisabledAt   *time.Time `json:"disabled_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	LastLoginAt  *time.Time `json:"last_login_at,omitempty"`
}

// NewUser holds the fields CreateUser writes. An empty PasswordHash stores
// NULL; an empty Source means local; an empty Role defaults to RoleAdmin. The
// break-glass flag is set only by migration seed or CreateFirstAdmin, never
// through this API.
type NewUser struct {
	Username     string
	DisplayName  string
	Email        *string
	PasswordHash string
	Source       string
	Role         string
}

const userCols = `id, username, display_name, email, COALESCE(password_hash, ''), source, role, is_break_glass, disabled_at, created_at, updated_at, last_login_at`

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	var u User
	if err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.PasswordHash, &u.Source,
		&u.Role, &u.IsBreakGlass, &u.DisabledAt, &u.CreatedAt, &u.UpdatedAt, &u.LastLoginAt); err != nil {
		return nil, err
	}
	return &u, nil
}

// getUser runs a single-row user query and returns nil, nil when no row matches.
func (d *DB) getUser(query string, args ...any) (*User, error) {
	u, err := scanUser(d.QueryRow(query, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return u, err
}

func userUniqueViolation(err error, constraint string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == constraint
}

func userCheckViolation(err error, constraint string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23514" && pgErr.ConstraintName == constraint
}

// CreateUser inserts a user. The username is trimmed and must not be empty,
// longer than UsernameMaxChars characters, hold a control character, or contain
// ':' (ErrUserInvalid); a username that differs from an existing one only in
// letter case is refused with ErrUsernameTaken. Only a local user may have a
// password (ErrUserInvalid otherwise). An empty Role defaults to RoleAdmin; any
// other invalid value returns ErrInvalidRole.
func (d *DB) CreateUser(n NewUser) (*User, error) {
	username := strings.TrimSpace(n.Username)
	if err := validUsername(username); err != nil {
		return nil, err
	}
	source := n.Source
	if source == "" {
		source = UserSourceLocal
	}
	role := n.Role
	if role == "" {
		role = RoleAdmin
	}
	if !ValidRole(role) {
		return nil, ErrInvalidRole
	}
	if n.PasswordHash != "" && source != UserSourceLocal {
		return nil, fmt.Errorf("%w: only a local user can have a password", ErrUserInvalid)
	}
	u, err := scanUser(d.QueryRow(`INSERT INTO users (username, display_name, email, password_hash, source, role)
VALUES ($1, $2, $3, NULLIF($4, ''), $5, $6)
RETURNING `+userCols, username, n.DisplayName, n.Email, n.PasswordHash, source, role))
	if userUniqueViolation(err, "uq_users_username_lower") {
		return nil, ErrUsernameTaken
	}
	return u, err
}

// CreateLocalUser creates a local password-authenticated user with an explicit
// role (RoleAdmin or RoleReadOnly).
func (d *DB) CreateLocalUser(username, passwordHash, role string) (*User, error) {
	if !ValidRole(role) {
		return nil, ErrInvalidRole
	}
	trimmed := strings.TrimSpace(username)
	return d.CreateUser(NewUser{
		Username:     trimmed,
		DisplayName:  trimmed,
		PasswordHash: passwordHash,
		Source:       UserSourceLocal,
		Role:         role,
	})
}

// ListUsers returns all users ordered by id ASC.
func (d *DB) ListUsers() ([]User, error) {
	rows, err := d.Query(`SELECT ` + userCols + ` FROM users ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]User, 0)
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// GetUserByID returns the user, or nil when there is none.
func (d *DB) GetUserByID(id int64) (*User, error) {
	return d.getUser(`SELECT `+userCols+` FROM users WHERE id=$1`, id)
}

// GetUserByUsername matches the username case-insensitively, as the unique
// index does, and returns nil when there is no such user. Disabled users are
// returned too: the caller decides what a disabled account may do.
func (d *DB) GetUserByUsername(username string) (*User, error) {
	return d.getUser(`SELECT `+userCols+` FROM users WHERE lower(username)=lower($1)`, strings.TrimSpace(username))
}

// GetLocalUserByUsername matches a local user case-insensitively and returns
// nil when no matching local account exists.
func (d *DB) GetLocalUserByUsername(username string) (*User, error) {
	return d.getUser(`SELECT `+userCols+` FROM users WHERE lower(username)=lower($1) AND source=$2`,
		strings.TrimSpace(username), UserSourceLocal)
}

// HasLocalPassword reports whether at least one local user has a password hash
// set (i.e. first-run /setup has completed or an operator was migrated).
func (d *DB) HasLocalPassword() (bool, error) {
	var exists bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE source=$1 AND password_hash IS NOT NULL)`, UserSourceLocal).Scan(&exists); err != nil {
		return false, err
	}
	return exists, nil
}

// CountActiveAdmins returns the number of enabled users with role='admin'.
func (d *DB) CountActiveAdmins() (int, error) {
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM users WHERE role=$1 AND disabled_at IS NULL`, RoleAdmin).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// CreateFirstAdmin atomically bootstraps the initial local break-glass admin
// when no local user has a password yet. If migration 0029 seeded a
// passwordless local break-glass ARTEX row, it populates that row in place;
// otherwise it inserts a new break-glass admin row. In the same transaction it
// revokes any stale sessions for that user and initializes/increments
// settings[versionKey] so pre-existing legacy tokens stay rejected.
// Returns (nil, 0, false, nil) if a local password already exists.
func (d *DB) CreateFirstAdmin(username, passwordHash, versionKey string) (u *User, version int64, created bool, err error) {
	trimmed := strings.TrimSpace(username)
	if err := validUsername(trimmed); err != nil {
		return nil, 0, false, err
	}
	if passwordHash == "" {
		return nil, 0, false, fmt.Errorf("%w: password hash is required", ErrUserInvalid)
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, 0, false, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, firstAdminLockKey); err != nil {
		return nil, 0, false, err
	}
	var initialized bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE source=$1 AND password_hash IS NOT NULL)`, UserSourceLocal).Scan(&initialized); err != nil {
		return nil, 0, false, err
	}
	if initialized {
		return nil, 0, false, nil
	}

	// Reuse a passwordless local row matching username, or the passwordless
	// break-glass ARTEX row seeded by migration 0029, if present.
	var seedID int64
	err = tx.QueryRow(`SELECT id FROM users WHERE lower(username)=lower($1) AND source=$2 AND password_hash IS NULL FOR UPDATE`,
		trimmed, UserSourceLocal).Scan(&seedID)
	if errors.Is(err, sql.ErrNoRows) {
		err = tx.QueryRow(`SELECT id FROM users WHERE lower(username)='artex' AND source=$1 AND is_break_glass AND password_hash IS NULL FOR UPDATE`,
			UserSourceLocal).Scan(&seedID)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, 0, false, err
	}
	if seedID > 0 {
		u, err = scanUser(tx.QueryRow(`UPDATE users
SET username=$1, display_name=$1, password_hash=$2, role=$3, is_break_glass=TRUE, disabled_at=NULL, updated_at=now()
WHERE id=$4
RETURNING `+userCols, trimmed, passwordHash, RoleAdmin, seedID))
	} else {
		u, err = scanUser(tx.QueryRow(`INSERT INTO users (username, display_name, password_hash, source, is_break_glass, role)
VALUES ($1, $1, $2, $3, TRUE, $4)
RETURNING `+userCols, trimmed, passwordHash, UserSourceLocal, RoleAdmin))
	}
	if userUniqueViolation(err, "uq_users_username_lower") {
		return nil, 0, false, ErrUsernameTaken
	}
	if err != nil {
		return nil, 0, false, err
	}

	if _, err := tx.Exec(`UPDATE user_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, u.ID); err != nil {
		return nil, 0, false, err
	}

	if versionKey != "" {
		var raw string
		if err := tx.QueryRow(`INSERT INTO settings(key, value) VALUES ($1, '1')
ON CONFLICT (key) DO UPDATE
SET value = (settings.value::bigint + 1)::text, updated_at = now()
RETURNING value`, versionKey).Scan(&raw); err != nil {
			return nil, 0, false, err
		}
		version, err = strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return nil, 0, false, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, 0, false, err
	}
	return u, version, true, nil
}

// lockActiveAdmins locks every enabled admin row in id order inside tx so two
// concurrent demotions/disables/deletes cannot both remove the last active admin.
func lockActiveAdmins(tx *sql.Tx) ([]int64, error) {
	rows, err := tx.Query(`SELECT id FROM users WHERE role=$1 AND disabled_at IS NULL ORDER BY id FOR UPDATE`, RoleAdmin)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	return ids, rows.Err()
}

// SetRole updates a user's role inside a transaction, refusing to demote the
// last active admin (ErrLastAdmin). When the role changes, all active sessions
// of the user are revoked in the same transaction.
func (d *DB) SetRole(id int64, role string) (*User, error) {
	return d.UpdateUser(id, &role, nil)
}

// UpdateUser updates role and/or disabled state in a single transaction,
// enforcing the last-active-admin guard (ErrLastAdmin). Whenever role changes
// or the user is disabled, all active sessions of that user are revoked in the
// same transaction.
func (d *DB) UpdateUser(id int64, role *string, disabled *bool) (*User, error) {
	if role != nil && !ValidRole(*role) {
		return nil, ErrInvalidRole
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	activeAdmins, err := lockActiveAdmins(tx)
	if err != nil {
		return nil, err
	}
	cur, err := scanUser(tx.QueryRow(`SELECT `+userCols+` FROM users WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, err
	}

	newRole := cur.Role
	if role != nil {
		newRole = *role
	}
	newDisabled := cur.DisabledAt != nil
	if disabled != nil {
		newDisabled = *disabled
	}

	curActiveAdmin := cur.Role == RoleAdmin && cur.DisabledAt == nil
	if curActiveAdmin && (newRole != RoleAdmin || newDisabled) && len(activeAdmins) <= 1 {
		return nil, ErrLastAdmin
	}

	var updated *User
	switch {
	case disabled == nil:
		updated, err = scanUser(tx.QueryRow(`UPDATE users SET role=$2, updated_at=now() WHERE id=$1 RETURNING `+userCols, id, newRole))
	case *disabled:
		updated, err = scanUser(tx.QueryRow(`UPDATE users SET role=$2, disabled_at=COALESCE(disabled_at, now()), updated_at=now() WHERE id=$1 RETURNING `+userCols, id, newRole))
	default:
		updated, err = scanUser(tx.QueryRow(`UPDATE users SET role=$2, disabled_at=NULL, updated_at=now() WHERE id=$1 RETURNING `+userCols, id, newRole))
	}
	if err != nil {
		return nil, err
	}

	if newRole != cur.Role || (disabled != nil && *disabled) {
		if _, err := tx.Exec(`UPDATE user_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, id); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return updated, nil
}

// RotateUserPassword updates a local user's password hash and revokes all of
// that user's active sessions in one transaction without touching the global
// password epoch.
func (d *DB) RotateUserPassword(id int64, hash string) (*User, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	u, err := scanUser(tx.QueryRow(`UPDATE users SET password_hash=NULLIF($2, ''), updated_at=now() WHERE id=$1 RETURNING `+userCols, id, hash))
	if userCheckViolation(err, "users_password_local_only") {
		return nil, fmt.Errorf("%w: only a local user can have a password", ErrUserInvalid)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE user_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, id); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return u, nil
}

// DeleteUser removes a user (cascading to user_sessions and user_identities) in
// a transaction, refusing to delete the last active admin (ErrLastAdmin).
func (d *DB) DeleteUser(id int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit

	activeAdmins, err := lockActiveAdmins(tx)
	if err != nil {
		return err
	}
	cur, err := scanUser(tx.QueryRow(`SELECT `+userCols+` FROM users WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUserNotFound
	}
	if err != nil {
		return err
	}
	if cur.Role == RoleAdmin && cur.DisabledAt == nil && len(activeAdmins) <= 1 {
		return ErrLastAdmin
	}
	if _, err := tx.Exec(`DELETE FROM users WHERE id=$1`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// SetUserPassword stores a new bcrypt hash; an empty hash clears the local
// password. A user from an identity provider cannot get one
// (ErrUserInvalid, users_password_local_only). It does not revoke sessions:
// the caller does that with RevokeUserSessions when the change must sign the
// user out. ok is false when the user does not exist.
func (d *DB) SetUserPassword(id int64, hash string) (ok bool, err error) {
	res, err := d.Exec(`UPDATE users SET password_hash=NULLIF($2, ''), updated_at=now() WHERE id=$1`, id, hash)
	if userCheckViolation(err, "users_password_local_only") {
		return false, fmt.Errorf("%w: only a local user can have a password", ErrUserInvalid)
	}
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// DisableUser marks the user disabled and revokes all of its sessions in the
// same transaction, so a disabled user keeps no working session. Disabling a
// disabled user keeps the first disabled_at. ok is false when the user does
// not exist. The last enabled break-glass user is not disabled
// (ErrLastBreakGlass). A server that caches session checks must drop its
// cache after calling this.
func (d *DB) DisableUser(id int64) (ok bool, err error) {
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	// Lock every enabled break-glass row, so two concurrent calls cannot each
	// disable one of the last two: the second one waits and then no longer
	// sees the row the first one disabled.
	rows, err := tx.Query(`SELECT id FROM users WHERE is_break_glass AND disabled_at IS NULL ORDER BY id FOR UPDATE`)
	if err != nil {
		return false, err
	}
	var enabledBreakGlass []int64
	for rows.Next() {
		var bid int64
		if err := rows.Scan(&bid); err != nil {
			rows.Close()
			return false, err
		}
		enabledBreakGlass = append(enabledBreakGlass, bid)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return false, err
	}
	if len(enabledBreakGlass) == 1 && enabledBreakGlass[0] == id {
		return false, ErrLastBreakGlass
	}
	res, err := tx.Exec(`UPDATE users SET disabled_at=COALESCE(disabled_at, now()), updated_at=now() WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	if _, err := tx.Exec(`UPDATE user_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, id); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// LinkIdentity links the account subject at identity provider providerID to
// the user. An identity belongs to one user only: linking one that is already
// linked, to this user or another, returns ErrIdentityLinked. Callers must
// never pick userID by matching the provider's email or username (see the
// comment on user_identities in 0029_users.sql).
func (d *DB) LinkIdentity(userID int64, providerID, subject string) error {
	if providerID == "" || subject == "" {
		return fmt.Errorf("%w: provider and subject are required", ErrUserInvalid)
	}
	_, err := d.Exec(`INSERT INTO user_identities (user_id, provider_id, subject) VALUES ($1, $2, $3)`, userID, providerID, subject)
	if userUniqueViolation(err, "uq_user_identities_provider_subject") {
		return ErrIdentityLinked
	}
	return err
}

// GetUserByIdentity returns the user linked to subject at providerID, or nil
// when the identity is not linked. The match is exact: subjects are opaque.
func (d *DB) GetUserByIdentity(providerID, subject string) (*User, error) {
	return d.getUser(`SELECT `+userCols+` FROM users
WHERE id = (SELECT user_id FROM user_identities WHERE provider_id=$1 AND subject=$2)`, providerID, subject)
}

// UserSession is one row of user_sessions. ID is the session token's jti.
type UserSession struct {
	ID         string     `json:"id"`
	UserID     int64      `json:"user_id"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	LastSeenAt time.Time  `json:"last_seen_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	UserAgent  string     `json:"user_agent"`
	ClientIP   string     `json:"client_ip"`
	// UserDisabled, Username, and UserRole are populated by GetSession from the
	// joined users row.
	UserDisabled bool   `json:"user_disabled,omitempty"`
	Username     string `json:"username,omitempty"`
	UserRole     string `json:"user_role,omitempty"`
}

// Active reports whether the session is neither revoked nor expired at now,
// and its user is not disabled.
func (s *UserSession) Active(now time.Time) bool {
	return s.RevokedAt == nil && !s.UserDisabled && now.Before(s.ExpiresAt)
}

// CreateSession records a new session for an existing, enabled user
// (ErrUserDisabled otherwise). The caller generates id (the token's jti)
// from a cryptographic random source. userAgent is cut to
// SessionUserAgentMax and clientIP to SessionClientIPMax bytes.
func (d *DB) CreateSession(id string, userID int64, expiresAt time.Time, userAgent, clientIP string) (*UserSession, error) {
	if id == "" {
		return nil, ErrSessionIDNeeded
	}
	s := UserSession{ID: id, UserID: userID, ExpiresAt: expiresAt,
		UserAgent: cutUTF8(userAgent, SessionUserAgentMax), ClientIP: cutUTF8(clientIP, SessionClientIPMax)}
	err := d.QueryRow(`INSERT INTO user_sessions (id, user_id, expires_at, user_agent, client_ip)
SELECT $1, id, $3, $4, $5 FROM users WHERE id=$2 AND disabled_at IS NULL
RETURNING created_at, expires_at, last_seen_at`, s.ID, s.UserID, s.ExpiresAt, s.UserAgent, s.ClientIP).Scan(
		&s.CreatedAt, &s.ExpiresAt, &s.LastSeenAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserDisabled
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// GetSession returns the session, revoked or expired ones and those of a
// disabled user included (check Active), or nil when there is none. Callers
// must treat nil as an invalid session: a token whose row is gone is not
// valid.
func (d *DB) GetSession(id string) (*UserSession, error) {
	var s UserSession
	err := d.QueryRow(`SELECT s.id, s.user_id, s.created_at, s.expires_at, s.last_seen_at, s.revoked_at,
	s.user_agent, s.client_ip, u.disabled_at IS NOT NULL, u.username, u.role
FROM user_sessions s JOIN users u ON u.id = s.user_id
WHERE s.id=$1`, id).Scan(
		&s.ID, &s.UserID, &s.CreatedAt, &s.ExpiresAt, &s.LastSeenAt, &s.RevokedAt, &s.UserAgent, &s.ClientIP, &s.UserDisabled, &s.Username, &s.UserRole)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// TouchSession sets last_seen_at to now on an active session. ok is false when
// the session does not exist, is revoked, has expired or belongs to a
// disabled user; nothing is written then.
func (d *DB) TouchSession(id string) (ok bool, err error) {
	res, err := d.Exec(`UPDATE user_sessions s SET last_seen_at=now()
FROM users u
WHERE s.id=$1 AND u.id=s.user_id AND u.disabled_at IS NULL
  AND s.revoked_at IS NULL AND s.expires_at > now()`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// RevokeSession revokes one session. ok is false when the session does not
// exist or was already revoked; the first revoked_at is kept.
func (d *DB) RevokeSession(id string) (ok bool, err error) {
	res, err := d.Exec(`UPDATE user_sessions SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// RevokeUserSessions revokes every session of the user that is not revoked yet
// and returns how many it revoked.
func (d *DB) RevokeUserSessions(userID int64) (int64, error) {
	res, err := d.Exec(`UPDATE user_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, userID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteUserSessions deletes all user_sessions rows belonging to userID and
// returns how many rows were removed.
func (d *DB) DeleteUserSessions(userID int64) (int64, error) {
	res, err := d.Exec(`DELETE FROM user_sessions WHERE user_id=$1`, userID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteExpiredSessions deletes the sessions that have expired by the
// database clock, revoked or not, and returns how many it deleted. It uses
// now(), as TouchSession does, so a server clock ahead of the database cannot
// delete a session the database still treats as live. A session that is
// revoked but not yet expired is kept, so it still reads as revoked.
func (d *DB) DeleteExpiredSessions() (int64, error) {
	res, err := d.Exec(`DELETE FROM user_sessions WHERE expires_at <= now()`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
