package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

const (
	jwtKeyFilename    = "jwt.key"
	authPassKey       = "auth.password_hash"
	authPwdVersionKey = "auth.password_version"
	jwtTTL            = 7 * 24 * time.Hour
	keyChars          = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// The lower bound matches the setup page's frontend validation — validation that
	// lives only in the frontend is as good as none: hitting the API directly bypasses
	// it. The upper bound is bcrypt's hard limit: past 72 bytes GenerateFromPassword returns ErrPasswordTooLong; rejecting early beats a cryptic "password encryption failed".
	// Both apply to new passwords only (init, change-password); login never checks
	// length, so passwords set under the old 8-character minimum still log in.
	minPasswordRunes = 12
	maxPasswordBytes = 72

	pwdLimitTokenPrefix = "tok:"
	pwdLimitUIDPrefix   = "uid:"

	RoleAdmin    = db.RoleAdmin
	RoleReadOnly = db.RoleReadOnly
)

// Principal is the authenticated caller attached to a request context.
type Principal struct {
	UserID   int64
	Username string
	Role     string
}

type principalCtxKey struct{}

func requestPrincipalFromCtx(r *http.Request) (Principal, bool) {
	p, ok := r.Context().Value(principalCtxKey{}).(Principal)
	return p, ok
}

func withPrincipal(r *http.Request, p Principal) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), principalCtxKey{}, p))
}

// dummyBcryptHash is a valid cost-10 bcrypt hash used to equalize login latency
// when the username does not exist, is non-local, has no password, or is disabled.
var dummyBcryptHash = mustGenerateDummyBcryptHash()

func mustGenerateDummyBcryptHash() []byte {
	var raw [32]byte
	_, _ = rand.Read(raw[:])
	h, err := bcrypt.GenerateFromPassword(raw[:], bcrypt.DefaultCost)
	if err != nil {
		panic("auth: generate dummy bcrypt hash: " + err.Error())
	}
	return h
}

// loginBcryptCompare is a test seam for verifying unconditional bcrypt execution
// on unknown/disabled users during login.
var loginBcryptCompare = bcrypt.CompareHashAndPassword

// errDataSourceUnavailable is the uniform reply when a password-related read fails.
// These handlers must never mistake a failed read for "not set": authInit once let an
// unauthenticated request through on a database error, overwriting the admin password.
const errDataSourceUnavailable = "Data source temporarily unavailable, please retry later"

// pwdState values. The zero value is unread, which still accepts a valid token
// at version 0. unreadable means a startup read failed and every token is rejected.
const (
	pwdUnread int32 = iota
	pwdReady
	pwdUnreadable
)

// validatePassword returns an empty string when passing, otherwise a reason ready to show the user.
func validatePassword(pw string) string {
	if utf8.RuneCountInString(pw) < minPasswordRunes {
		return fmt.Sprintf("Password must be at least %d characters", minPasswordRunes)
	}
	if len(pw) > maxPasswordBytes {
		return fmt.Sprintf("Password must not exceed %d bytes", maxPasswordBytes)
	}
	return ""
}

// jwtLegacyBaseDir is the second legacy key location (the executable's directory,
// where releases before ARTEX_JWT_KEY_DIR wrote the key). A var so tests can point it
// at a temp dir.
var jwtLegacyBaseDir = config.BaseDir

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir is
// ARTEX_JWT_KEY_DIR (the /app/keys volume in Docker) or the project base dir, NOT
// the browsable workspace root (dataDir) — the signing key must never be
// listable/downloadable via the file manager. When keyDir/jwt.key is missing, a key
// at dataDir/jwt.key, then at BaseDir()/jwt.key, is migrated (key preserved, so
// sessions stay valid) and the old file removed. Otherwise a random key is
// generated. An existing key file is never overwritten.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("create jwt key dir: %w", err)
	}
	if err := os.Chmod(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("chmod jwt key dir: %w", err)
	}
	path := filepath.Join(keyDir, jwtKeyFilename)
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if err := migrateJWTKey(path, dataDir); err != nil {
			return nil, err
		}
	}
	data, err := os.ReadFile(path)
	if err == nil {
		key := strings.TrimSpace(string(data))
		if len(key) < 32 {
			return nil, fmt.Errorf("jwt key %s is shorter than 32 bytes; fix or remove it (it is never overwritten)", path)
		}
		return []byte(key), nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read jwt key: %w", err)
	}
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	if err := writeNewJWTKey(path, buf); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] new JWT key written to %s", path)
	return buf, nil
}

// migrateJWTKey copies the first legacy key found (dataDir, then BaseDir) to dst
// and removes the old file. Candidates equal to dst are skipped.
func migrateJWTKey(dst, dataDir string) error {
	for _, src := range []string{
		filepath.Join(dataDir, jwtKeyFilename),
		filepath.Join(jwtLegacyBaseDir(), jwtKeyFilename),
	} {
		if samePath(src, dst) {
			continue
		}
		data, err := os.ReadFile(src)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			log.Printf("[auth] cannot read legacy JWT key %s: %v", src, err)
			continue
		}
		if err := writeNewJWTKey(dst, data); err != nil {
			return fmt.Errorf("migrate jwt key from %s: %w", src, err)
		}
		if err := os.Remove(src); err != nil {
			log.Printf("[auth] JWT key copied to %s but the old file %s could not be removed: %v", dst, src, err)
		}
		log.Printf("[auth] JWT key migrated from %s to %s", src, dst)
		return nil
	}
	return nil
}

// writeNewJWTKey creates path with mode 0600, failing if it already exists.
func writeNewJWTKey(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func samePath(a, b string) bool {
	if absA, err := filepath.Abs(a); err == nil {
		a = absA
	}
	if absB, err := filepath.Abs(b); err == nil {
		b = absB
	}
	return a == b
}

// jwtIssuer and jwtAudience go into every new session token. Tokens issued
// before they were added carry neither claim and are still accepted.
const (
	jwtIssuer   = "artex"
	jwtAudience = "artex-api"
)

// sessionClaims carries the global password version (emergency epoch), user id,
// and standard JWT claims. Per-user session revocation is backed by user_sessions
// rows keyed by ID (jti).
type sessionClaims struct {
	UID int64 `json:"uid,omitempty"`
	Pwd int64 `json:"pwd"`
	jwt.RegisteredClaims
}

// signSessionJWT issues an HS256 token for user ARTEX, bound to a password
// version and to the session row jti, expiring at exp. A token without a jti
// is refused here, so no new token can skip the session row.
func signSessionJWT(key []byte, version int64, jti string, exp time.Time) (string, error) {
	return signSessionJWTForUser(key, 0, artexUsername, version, jti, exp)
}

// signSessionJWTForUser issues an HS256 token for userID/username, bound to the
// global password epoch version and to the session row jti, expiring at exp.
// A token without a jti is refused here, so no new token can skip the session row.
func signSessionJWTForUser(key []byte, userID int64, username string, version int64, jti string, exp time.Time) (string, error) {
	if jti == "" {
		return "", errors.New("session token without a session id")
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, sessionClaims{
		UID: userID,
		Pwd: version,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    jwtIssuer,
			Audience:  jwt.ClaimStrings{jwtAudience},
			Subject:   username,
			ID:        jti,
			ExpiresAt: jwt.NewNumericDate(exp),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}).SignedString(key)
}

// parseSessionJWT returns the claims of tokenStr when it is a valid,
// non-expired session token. Only HS256 is accepted, and a token without exp
// is refused (every release has set it). The iss and aud claims
// are checked when present; tokens issued before they were added have neither.
func parseSessionJWT(tokenStr string, key []byte) (*sessionClaims, bool) {
	claims := &sessionClaims{}
	t, err := jwt.ParseWithClaims(tokenStr, claims, func(*jwt.Token) (any, error) {
		return key, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithExpirationRequired())
	if err != nil || !t.Valid {
		return nil, false
	}
	if claims.Issuer != "" && claims.Issuer != jwtIssuer {
		return nil, false
	}
	if len(claims.Audience) > 0 && !slices.Contains(claims.Audience, jwtAudience) {
		return nil, false
	}
	return claims, true
}

// verifyJWT returns true when tokenStr is a valid, non-expired session token
// for the password version (verifiedClaims). It does not read the session
// row; sessionOK does.
func verifyJWT(tokenStr string, key []byte, version int64) bool {
	_, ok := verifiedClaims(tokenStr, key, version)
	return ok
}

// verifiedClaims returns the claims of tokenStr when it is a valid,
// non-expired session token (parseSessionJWT). version 0 means no password
// change is stored yet, and any valid token is accepted. A later version
// requires the token's pwd claim to equal it.
func verifiedClaims(tokenStr string, key []byte, version int64) (*sessionClaims, bool) {
	claims, ok := parseSessionJWT(tokenStr, key)
	if !ok || (version > 0 && claims.Pwd != version) {
		return nil, false
	}
	return claims, true
}

// sessionOK reports whether token is a live session (checkSession). A failed
// password version read or a failed session lookup rejects the token.
func (s *Server) sessionOK(token string) bool {
	claims, _ := s.checkSession(token)
	return claims != nil
}

// authenticate validates token and returns its authoritative Principal.
func (s *Server) authenticate(token string) (Principal, bool) {
	claims, p, err := s.checkSessionPrincipal(token)
	if err != nil || claims == nil {
		return Principal{}, false
	}
	return p, true
}

// checkSession returns the claims of token when it is a live session: a valid
// token for the password version this process has loaded, whose session row
// is active. It returns nil otherwise. err is set when the session store
// could not be read; the token is rejected then too, and a caller that can
// ask the client to retry answers 503 instead of 401.
func (s *Server) checkSession(token string) (*sessionClaims, error) {
	claims, _, err := s.checkSessionPrincipal(token)
	return claims, err
}

// checkSessionPrincipal validates token and resolves its Principal from the
// live user_sessions/users join (or legacy ARTEX token rules when claims.ID is
// empty).
func (s *Server) checkSessionPrincipal(token string) (*sessionClaims, Principal, error) {
	if token == "" || s.pwdState.Load() == pwdUnreadable {
		return nil, Principal{}, nil
	}
	claims, ok := verifiedClaims(token, s.jwtKey, s.pwdVersion.Load())
	if !ok {
		return nil, Principal{}, nil
	}
	if claims.ID == "" {
		if !legacyTokenOK(claims) {
			return nil, Principal{}, nil
		}
		if store := s.sessionStore(); store != nil {
			u, err := store.GetUserByUsername(claims.Subject)
			if err != nil {
				logSessionStoreError("legacy user lookup", err)
				return nil, Principal{}, err
			}
			if u == nil || u.DisabledAt != nil {
				return nil, Principal{}, nil
			}
			role := u.Role
			if role == "" {
				role = db.RoleAdmin
			}
			if !db.ValidRole(role) {
				return nil, Principal{}, nil
			}
			return claims, Principal{UserID: u.ID, Username: u.Username, Role: role}, nil
		}
		return claims, Principal{Username: claims.Subject, Role: db.RoleAdmin}, nil
	}
	p, active, err := s.sessionPrincipal(claims.ID, claims)
	if err != nil || !active {
		return nil, Principal{}, err
	}
	return claims, p, nil
}

// requestPrincipal returns the Principal already validated by requireAuth on r,
// or falls back to validating the bearer token when called directly or on a
// route exempt from requireAuth by prefix.
func (s *Server) requestPrincipal(r *http.Request) (Principal, bool, error) {
	if p, ok := requestPrincipalFromCtx(r); ok {
		return p, true, nil
	}
	claims, p, err := s.checkSessionPrincipal(extractToken(r))
	if err != nil {
		return Principal{}, false, err
	}
	if claims == nil {
		return Principal{}, false, nil
	}
	return p, true, nil
}

// legacyIssuedBefore is when this process started. Tokens without a jti were
// issued by releases before session rows; this one never issues them. One
// issued after an upgrade (by an older replica, or after a rollback) is
// accepted only if its iat is before this process started.
var legacyIssuedBefore = time.Now()

var legacyTokenLog sync.Once

// legacyTokenOK decides whether a valid token without a jti is accepted. Such
// tokens were issued before session rows existed. They stay accepted until
// they expire, so an upgrade signs no one out, but only in the shape those
// releases issued: issued before this process started, with an expiry at most
// jwtTTL after issue. So no token without a jti outlives the start of this
// process by more than jwtTTL. They have no row, so logout cannot revoke them;
// a password change or rotate-secrets still does, through the password
// version. Returning false here forces them to sign in again (#790,
// question 4); once jwtTTL has passed after the upgrade, this can go.
//
// The disabled state of the user is not checked here: these tokens are all
// for ARTEX, the break-glass account, which db.DisableUser refuses to
// disable while it is the last enabled break-glass user, and no code in this
// release disables users. The phase that adds other users and their
// disabling must check it or drop this function.
func legacyTokenOK(c *sessionClaims) bool {
	if c.IssuedAt == nil || c.ExpiresAt == nil ||
		!c.IssuedAt.Before(legacyIssuedBefore) || c.ExpiresAt.Sub(c.IssuedAt.Time) > jwtTTL {
		return false
	}
	legacyTokenLog.Do(func() {
		log.Printf("[auth] accepting session tokens issued before session rows (no session id) until they expire")
	})
	return true
}

// artexUsername is the single account login accepts.
const artexUsername = "ARTEX"

// sessionStore is the part of *db.DB that backs session tokens. A field on
// Server so tests can run login without PostgreSQL.
type sessionStore interface {
	GetUserByUsername(username string) (*db.User, error)
	GetLocalUserByUsername(username string) (*db.User, error)
	CreateSession(id string, userID int64, expiresAt time.Time, userAgent, clientIP string) (*db.UserSession, error)
	GetSession(id string) (*db.UserSession, error)
	TouchSession(id string) (bool, error)
	RevokeSession(id string) (bool, error)
	DeleteExpiredSessions() (int64, error)
}

var errNoSessionStore = errors.New("session store unavailable")

func (s *Server) sessionStore() sessionStore {
	if s.sessions != nil {
		return s.sessions
	}
	if s.m != nil && s.m.pg != nil {
		return s.m.pg
	}
	return nil
}

// sessionPrincipal reports whether the session row id exists, is not revoked,
// has not expired, and belongs to an enabled user, returning its Principal.
// Any store error rejects the session. A row found active is trusted for
// sessionRecheck without another read (sessionCache), so a streaming handler
// that checks its token on every event does not read the table on every event.
// The use is recorded in last_seen_at at most once per sessionTouchInterval
// per session and process, roughly.
func (s *Server) sessionPrincipal(id string, claims *sessionClaims) (Principal, bool, error) {
	store := s.sessionStore()
	if store == nil {
		return Principal{}, false, errNoSessionStore
	}
	now := time.Now()
	if p, ok := s.sessCache.freshPrincipal(id, now); ok {
		return p, true, nil
	}
	gen := s.sessCache.generation()
	sess, err := store.GetSession(id)
	if err != nil {
		logSessionStoreError("session lookup", err)
		return Principal{}, false, err
	}
	if sess == nil || !sess.Active(now) {
		return Principal{}, false, nil
	}
	if claims != nil && claims.UID > 0 && sess.UserID != claims.UID {
		return Principal{}, false, nil
	}
	if s.sessCache.touchDue(id, now) {
		ok, err := store.TouchSession(id)
		if err != nil {
			s.sessCache.forget(id)
			logSessionStoreError("session touch", err)
			return Principal{}, false, err
		}
		if !ok { // revoked or expired since the read
			s.sessCache.forget(id)
			return Principal{}, false, nil
		}
	}
	username := sess.Username
	if username == "" && claims != nil {
		username = claims.Subject
	}
	role := sess.UserRole
	if !db.ValidRole(role) {
		return Principal{}, false, nil
	}
	p := Principal{
		UserID:   sess.UserID,
		Username: username,
		Role:     role,
	}
	s.sessCache.rememberPrincipal(id, gen, now, sess.ExpiresAt, p)
	return p, true, nil
}

var sessionErrLogAt atomic.Int64

// logSessionStoreError logs a session store failure (lookup, touch, create,
// revoke, expired-row delete) at most once per 10 seconds for all of them:
// during an outage every request fails the same way.
func logSessionStoreError(what string, err error) {
	now := time.Now().Unix()
	last := sessionErrLogAt.Load()
	if now-last < 10 || !sessionErrLogAt.CompareAndSwap(last, now) {
		return
	}
	log.Printf("[auth] %s failed: %v", what, err)
}

const (
	// sessionRecheck is how long a session row found active is trusted
	// without reading it again. A revocation in this process (logout,
	// password change) takes effect at once; one written by another process
	// (rotate-secrets, reset-password.sh) within this time. The same holds
	// for a disabled user (the row read joins users): code in this process
	// that calls db.DisableUser must call sessCache.revokedAll after it.
	sessionRecheck       = 2 * time.Second
	sessionTouchInterval = time.Minute
	sessionCacheMax      = 4096
	userAgentMaxBytes    = db.SessionUserAgentMax
)

// sessionCache remembers, per session id, until when the row is trusted as
// active and when last_seen_at was last written. It holds at most
// sessionCacheMax entries; when full it keeps only entries still in use, at
// most half of the limit, so at worst a session is read or touched early.
//
// A revocation in this process bumps gen. A check that read the row before
// the bump does not remember it (remember compares gen), so a concurrent
// check cannot put a revoked session back.
type sessionCache struct {
	mu      sync.Mutex
	gen     uint64
	entries map[string]sessionCacheEntry
}

type sessionCacheEntry struct {
	activeUntil time.Time // zero: not trusted, read the row
	touched     time.Time
	principal   Principal
}

func (c *sessionCache) generation() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gen
}

// fresh reports whether id was found active recently enough to skip the read.
func (c *sessionCache) fresh(id string, now time.Time) bool {
	_, ok := c.freshPrincipal(id, now)
	return ok
}

// freshPrincipal returns the cached Principal when id is still trusted.
func (c *sessionCache) freshPrincipal(id string, now time.Time) (Principal, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[id]
	if ok && now.Before(e.activeUntil) {
		return e.principal, true
	}
	return Principal{}, false
}

// touchDue reports whether last_seen_at should be written now, and if so
// records now.
func (c *sessionCache) touchDue(id string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[id]
	if ok && now.Sub(e.touched) < sessionTouchInterval {
		return false
	}
	e.touched = now
	c.put(id, e, now)
	return true
}

// remember trusts id as active until now+sessionRecheck (never past its
// expiry), unless a revocation happened since gen was read.
func (c *sessionCache) remember(id string, gen uint64, now, expires time.Time) {
	c.rememberPrincipal(id, gen, now, expires, Principal{})
}

// rememberPrincipal trusts id as active with principal p until
// now+sessionRecheck (never past its expiry), unless a revocation happened
// since gen was read.
func (c *sessionCache) rememberPrincipal(id string, gen uint64, now, expires time.Time, p Principal) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen != c.gen {
		return
	}
	e := c.entries[id]
	e.activeUntil = now.Add(sessionRecheck)
	if expires.Before(e.activeUntil) {
		e.activeUntil = expires
	}
	e.principal = p
	c.put(id, e, now)
}

// put stores e under id; c.mu is held.
func (c *sessionCache) put(id string, e sessionCacheEntry, now time.Time) {
	if _, ok := c.entries[id]; !ok && len(c.entries) >= sessionCacheMax {
		kept := make(map[string]sessionCacheEntry)
		for k, v := range c.entries {
			if len(kept) >= sessionCacheMax/2 {
				break
			}
			if now.Before(v.activeUntil) || now.Sub(v.touched) < sessionTouchInterval {
				kept[k] = v
			}
		}
		c.entries = kept
	}
	if c.entries == nil {
		c.entries = make(map[string]sessionCacheEntry)
	}
	c.entries[id] = e
}

// forget drops id after a failed or negative check.
func (c *sessionCache) forget(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, id)
}

// revoked stops trusting id and bumps gen, after a revocation in this
// process. The touch time is kept: a revoked row needs no touch.
func (c *sessionCache) revoked(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	if e, ok := c.entries[id]; ok {
		e.activeUntil = time.Time{}
		c.entries[id] = e
	}
}

// revokedUser stops trusting every cached session belonging to userID and
// bumps gen, leaving other users' cached sessions intact.
func (c *sessionCache) revokedUser(userID int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	for id, e := range c.entries {
		if e.principal.UserID == userID {
			e.activeUntil = time.Time{}
			c.entries[id] = e
		}
	}
}

// revokedAll drops every entry and bumps gen, after a global revocation.
func (c *sessionCache) revokedAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	c.entries = nil
}

// newSessionID returns a random 128-bit session id (the token's jti).
func newSessionID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// issueSession creates a session row for the default ARTEX user and returns a
// token carrying its id. Used by tests that exercise session mechanics without
// creating named users.
func (s *Server) issueSession(r *http.Request, version int64) (string, error) {
	store := s.sessionStore()
	if store == nil {
		return "", errNoSessionStore
	}
	u, err := store.GetUserByUsername(artexUsername)
	if err != nil {
		return "", err
	}
	if u == nil {
		return "", errors.New("user ARTEX is missing (migration 0029 seeds it)")
	}
	return s.issueSessionForUser(r, u, version)
}

// issueSessionForUser creates a session row for u and returns a token carrying
// its id. The row expires with the token. Expired rows are deleted here too:
// login is rare and rate limited, so this keeps the table small without a
// background job; a failed delete is logged and login goes on.
func (s *Server) issueSessionForUser(r *http.Request, u *db.User, version int64) (string, error) {
	store := s.sessionStore()
	if store == nil {
		return "", errNoSessionStore
	}
	if u == nil {
		return "", errAccountDisabled
	}
	if u.DisabledAt != nil {
		return "", errAccountDisabled
	}
	if _, err := store.DeleteExpiredSessions(); err != nil {
		logSessionStoreError("deleting expired sessions", err)
	}
	jti, err := newSessionID()
	if err != nil {
		return "", err
	}
	// NumericDate keeps whole seconds; the row gets the same instant.
	exp := time.Now().Add(jwtTTL).Truncate(time.Second)
	if _, err := store.CreateSession(jti, u.ID, exp, sessionUserAgent(r), clientIP(r, s.trustedProxies)); err != nil {
		// db.ErrUserDisabled covers a missing user too; the user was read
		// just above, so here it means disabled (or deleted) since then.
		if errors.Is(err, db.ErrUserDisabled) {
			return "", errAccountDisabled
		}
		return "", err
	}
	return signSessionJWTForUser(s.jwtKey, u.ID, u.Username, version, jti, exp)
}

var errAccountDisabled = errors.New("account is disabled")

// issueSessionFailed answers a failed issueSession: 403 for a disabled
// account, 503 for anything else.
func issueSessionFailed(w http.ResponseWriter, err error) {
	if errors.Is(err, errAccountDisabled) {
		writeErr(w, 403, "Account is disabled")
		return
	}
	logSessionStoreError("creating a session", err)
	writeErr(w, 503, errDataSourceUnavailable)
}

// sessionUserAgent returns the User-Agent cut to userAgentMaxBytes on a
// character boundary, as valid UTF-8 without control, format (such as the
// right-to-left override U+202E) or line and paragraph separator characters,
// so it is stored and shown as one plain line.
func sessionUserAgent(r *http.Request) string {
	ua := r.UserAgent()
	if len(ua) > userAgentMaxBytes {
		ua = ua[:userAgentMaxBytes]
	}
	return strings.Map(func(c rune) rune {
		if unicode.In(c, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return -1
		}
		return c
	}, strings.ToValidUTF8(ua, ""))
}

func (s *Server) passwordHashKey() string {
	if s.authHashKey != "" {
		return s.authHashKey
	}
	return authPassKey
}

func (s *Server) passwordVersionKey() string {
	if s.authVersionKey != "" {
		return s.authVersionKey
	}
	return authPwdVersionKey
}

// applyPasswordVersion records a version that was just committed.
func (s *Server) applyPasswordVersion(n int64) {
	s.pwdVersion.Store(n)
	s.pwdState.Store(pwdReady)
}

// jwtSubject returns the subject of tokenStr when it is a valid, non-expired
// session token (parseSessionJWT), and "" otherwise.
func jwtSubject(tokenStr string, key []byte) string {
	claims, ok := parseSessionJWT(tokenStr, key)
	if !ok {
		return ""
	}
	return claims.Subject
}

// sessionClaimsKey holds, in a request context, the claims requireAuth
// validated for the request.
type sessionClaimsKey struct{}

// requestClaims returns the claims requireAuth validated for r, or nil.
func requestClaims(r *http.Request) *sessionClaims {
	c, _ := r.Context().Value(sessionClaimsKey{}).(*sessionClaims)
	return c
}

// approver is who a human decision is recorded for: the authenticated user's
// username. It uses the Principal/claims requireAuth validated, so the decision
// is recorded for the session that was let in, without a second check that a
// concurrent logout could fail. Without them (a handler called directly) it
// checks the token itself.
func (s *Server) approver(r *http.Request) string {
	if p, ok := requestPrincipalFromCtx(r); ok && p.Username != "" {
		return p.Username
	}
	if c := requestClaims(r); c != nil {
		return c.Subject
	}
	p, ok := s.authenticate(extractToken(r))
	if !ok {
		return ""
	}
	return p.Username
}

// extractToken reads the JWT from Authorization: Bearer only. URLs must never
// carry reusable session credentials, including for SSE. A cookie is never a
// session either: the browser attaches cookies to requests a foreign page makes,
// while a bearer token is put there by the caller. The console sends the bearer
// header on every API call; its artex_token cookie only tells the Next.js
// route guard (web/src/proxy.ts) that a login happened.
func extractToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	return ""
}

// originMatchesRequest checks strictly whether the Origin header matches the
// request's scheme and host:port, without trusting Sec-Fetch-Site. Used by
// cors() before echoing Access-Control-Allow-Origin so a non-browser caller or
// proxy cannot trigger reflection of an arbitrary Origin via Sec-Fetch-Site.
func originMatchesRequest(r *http.Request) bool {
	o, err := url.Parse(r.Header.Get("Origin"))
	if err != nil || o.Host == "" {
		return false
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return strings.EqualFold(o.Scheme, scheme) && hostWithPort(o.Host, scheme) == hostWithPort(r.Host, scheme)
}

// hostWithPort returns host in lower case with its port, the scheme's default
// when host names none.
func hostWithPort(host, scheme string) string {
	u := url.URL{Host: host}
	port := u.Port()
	if port == "" {
		port = "80"
		if scheme == "https" {
			port = "443"
		}
	}
	return strings.ToLower(u.Hostname()) + ":" + port
}

// loopbackOrigin reports whether the Origin and the request target are both
// loopback names, on any port. `next dev` serves the console on :3000 and opens
// the live streams directly against the Go backend on :8787, which is a
// cross-origin request that the strict same-origin policy refuses. Only cors()
// uses this.
func loopbackOrigin(r *http.Request) bool {
	o, err := url.Parse(r.Header.Get("Origin"))
	if err != nil || o.Host == "" {
		return false
	}
	target := url.URL{Host: r.Host}
	return isLoopbackHost(o.Hostname()) && isLoopbackHost(target.Hostname())
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// requireAuth wraps h with JWT validation.
// /api/auth/* (except /api/auth/me, /api/auth/change-password and
// /api/auth/logout), /api/health and /api/ready are exempt.
// The session is only ever the bearer token (extractToken), so a foreign page
// cannot act with the operator's session through a cookie the browser attaches
// on its own.
func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if (strings.HasPrefix(p, "/api/auth/") && p != "/api/auth/me" && p != "/api/auth/change-password" && p != "/api/auth/logout") || p == "/api/health" || p == "/api/ready" {
			h.ServeHTTP(w, r)
			return
		}
		tok := extractToken(r)
		if tok == "" {
			writeErr(w, 401, "Unauthorized")
			return
		}
		claims, principal, err := s.checkSessionPrincipal(tok)
		if err != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		if claims == nil {
			writeErr(w, 401, "token is invalid or expired")
			return
		}
		ctx := context.WithValue(r.Context(), sessionClaimsKey{}, claims)
		ctx = context.WithValue(ctx, principalCtxKey{}, principal)
		h.ServeHTTP(w, r.WithContext(ctx))
	})
}

// GET /api/auth/me — returns the authenticated caller's identity and role.
func (s *Server) authMe(w http.ResponseWriter, r *http.Request) {
	p, ok, err := s.requestPrincipal(r)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	writeJSON(w, 200, map[string]any{
		"id":       p.UserID,
		"username": p.Username,
		"role":     p.Role,
	})
}

// GET /api/auth/status — reports whether a local admin password has been initialised.
// A read failure must answer 503, not initialized:false: on initialized:false the
// frontend ships the user to /setup to set a password (login/page.tsx); wrapping a
// database outage in a 200 pushes the user toward overwriting the existing password.
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	initialized, err := pg.HasLocalPassword()
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]any{"initialized": initialized})
}

// setupTokenOut is where the setup token is printed: the stderr of the process.
// It is a variable so that tests can capture it.
var setupTokenOut io.Writer = os.Stderr

// initSetupToken generates the one-time setup token when no local password is set
// and prints it on the server console. Without it, anyone who can reach the port
// before the operator could claim the instance through POST /api/auth/init.
// The token goes to stderr directly, not through the standard logger: the log
// sink keeps every line for /api/logs and persists it.
func (s *Server) initSetupToken() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	var initialized bool
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		initialized, err = s.m.pg.HasLocalPassword()
		if err == nil {
			if initialized {
				return
			}
			break
		}
		log.Printf("[auth] password lookup attempt %d/3: %v", attempt, err)
		if attempt < 3 {
			time.Sleep(time.Duration(attempt) * 100 * time.Millisecond)
		}
	}
	if err != nil {
		log.Printf("[auth] password lookup failed; not issuing a setup token: %v", err)
		return
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		log.Fatalf("[auth] generate setup token: %v", err)
	}
	token := hex.EncodeToString(buf)
	s.setupMu.Lock()
	s.setupToken = token
	s.setupMu.Unlock()
	fmt.Fprintln(setupTokenOut, time.Now().Format("2006/01/02 15:04:05"), "[auth] no admin password is set. Setup token for the /setup page:", token)
	log.Printf("[auth] no admin password is set. The setup token for the /setup page was printed on the server console (stderr); it is not kept in this log")
}

// loadPasswordVersion reads auth.password_version. A missing key leaves the
// version at zero, which accepts every valid token. A read that still fails
// after three tries rejects every token. Login calls this again when the
// state is unreadable, and stays closed if that read fails too.
func (s *Server) loadPasswordVersion() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	var raw string
	var ok bool
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		raw, ok, err = s.m.pg.GetSetting(s.passwordVersionKey())
		if err == nil {
			break
		}
		log.Printf("[auth] password version attempt %d/3: %v", attempt, err)
		if attempt < 3 {
			time.Sleep(time.Duration(attempt) * 100 * time.Millisecond)
		}
	}
	if err != nil {
		log.Printf("[auth] password version unreadable; rejecting sessions until login can read it: %v", err)
		s.pwdState.Store(pwdUnreadable)
		return
	}
	if !ok || raw == "" {
		s.pwdVersion.Store(0)
		s.pwdState.Store(pwdReady)
		return
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		log.Printf("[auth] password version %q is not a counter; rejecting sessions until login can read it", raw)
		s.pwdState.Store(pwdUnreadable)
		return
	}
	s.applyPasswordVersion(n)
}

// checkSetupToken compares got with the active setup token in constant time.
// It fails when no token is active.
func (s *Server) checkSetupToken(got string) bool {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	return s.setupToken != "" && subtle.ConstantTimeCompare([]byte(got), []byte(s.setupToken)) == 1
}

// POST /api/auth/init — creates/bootstraps the first local break-glass admin;
// rejected if a local password is already set. Requires the setup token from
// the server console.
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	initialized, err := pg.HasLocalPassword()
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if initialized {
		writeErr(w, 403, "Password is already set")
		return
	}
	var req struct {
		Username   string `json:"username"`
		Password   string `json:"password"`
		SetupToken string `json:"setup_token"`
	}
	if err := decode(w, r, &req); err != nil || req.Password == "" {
		writeErr(w, 400, "Password cannot be empty")
		return
	}
	username := strings.TrimSpace(req.Username)
	if username == "" {
		username = artexUsername
	}
	if err := db.ValidateUsername(username); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// 403, not 401: the frontend treats any 401 as an expired session and redirects to /login.
	if !s.checkSetupToken(req.SetupToken) {
		writeErr(w, 403, "Invalid setup token. The server log prints it at startup while no password is set")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Password encryption failed")
		return
	}
	// CreateFirstAdmin serializes concurrent /setup calls under an advisory lock
	// so no second admin can be created through /setup.
	user, version, created, err := pg.CreateFirstAdmin(username, string(hash), s.passwordVersionKey())
	if err != nil {
		if errors.Is(err, db.ErrUserInvalid) {
			writeErr(w, 400, err.Error())
			return
		}
		log.Printf("[auth] saving the password failed: %v", err)
		writeErr(w, 500, "Save failed")
		return
	}
	if !created {
		writeErr(w, 403, "Password is already set")
		return
	}
	s.setupMu.Lock()
	s.setupToken = ""
	s.setupMu.Unlock()
	s.applyPasswordVersion(version)
	s.sessCache.revokedAll()
	tok, err := s.issueSessionForUser(r, user, version)
	if err != nil {
		issueSessionFailed(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"token": tok})
}

// POST /api/auth/change-password — changes the caller's own password. Requires
// a valid session (this route is under /api/auth/* which requireAuth exempts,
// so the token is validated here) AND the current password. Revokes only the
// caller's sessions without bumping the global password epoch.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	p, ok, err := s.requestPrincipal(r)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	r = withPrincipal(r, p)
	if wait := s.passwordChangeWait(r); wait > 0 {
		secs := int((wait + time.Second - 1) / time.Second)
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeErr(w, 429, fmt.Sprintf("Too many password change attempts, try again in %d seconds", secs))
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if req.NewPassword == "" {
		writeErr(w, 400, "New password cannot be empty")
		return
	}
	if msg := validatePassword(req.NewPassword); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	var user *db.User
	if p.UserID > 0 {
		user, err = pg.GetUserByID(p.UserID)
	} else {
		user, err = pg.GetLocalUserByUsername(p.Username)
	}
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if user == nil || user.Source != db.UserSourceLocal || user.PasswordHash == "" || user.DisabledAt != nil {
		writeErr(w, 403, "Password not initialized; set a password first")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.OldPassword)); err != nil {
		// 403, not 401: the frontend treats any 401 as an expired session and
		// redirects to /login. A wrong current password is a failed re-check on
		// a valid session, like authInit's bad setup token.
		writeErr(w, 403, "Current password is wrong")
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Password encryption failed")
		return
	}
	// Hash update and per-user session revocation commit together; the global
	// password epoch is untouched so other users stay logged in. A failed write
	// returns 500 and leaves the previous password and sessions intact.
	if _, err := pg.RotateUserPassword(user.ID, string(newHash)); err != nil {
		log.Printf("[auth] saving the password failed: %v", err)
		writeErr(w, 500, "Save failed")
		return
	}
	s.passwordChangeReset(r)
	s.sessCache.revokedUser(user.ID)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/auth/logout — revokes the session of the request's token and
// answers 204. requireAuth exempts /api/auth/*, so the token is checked here:
// an invalid one gets 401. A token issued before session rows has no jti and
// nothing to revoke; it gets 204 too and stays valid until it expires
// (legacyTokenOK).
func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	claims, err := s.checkSession(extractToken(r))
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if claims == nil {
		writeErr(w, 401, "Unauthorized")
		return
	}
	if claims.ID != "" {
		// checkSession found a store, so sessionStore is not nil here.
		if _, err := s.sessionStore().RevokeSession(claims.ID); err != nil {
			logSessionStoreError("revoking a session", err)
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		s.sessCache.revoked(claims.ID)
	}
	w.WriteHeader(http.StatusNoContent)
}

// passwordChangeWait records one authenticated change-password attempt against
// the client IP, the session token, and (when present) the caller's user id.
// Any bucket can block; rotating the source address or holding multiple tokens
// still hits the token/uid bucket.
func (s *Server) passwordChangeWait(r *http.Request) time.Duration {
	if s.pwdLimit == nil {
		return 0
	}
	ip := clientIP(r, s.trustedProxies)
	tok := pwdLimitTokenPrefix + extractToken(r)
	wait := max(s.pwdLimit.allow(ip), s.pwdLimit.allow(tok))
	if p, ok := requestPrincipalFromCtx(r); ok && p.UserID > 0 {
		wait = max(wait, s.pwdLimit.allow(fmt.Sprintf("%s%d", pwdLimitUIDPrefix, p.UserID)))
	}
	return wait
}

func (s *Server) passwordChangeReset(r *http.Request) {
	if s.pwdLimit == nil {
		return
	}
	s.pwdLimit.reset(clientIP(r, s.trustedProxies))
	s.pwdLimit.reset(pwdLimitTokenPrefix + extractToken(r))
	if p, ok := requestPrincipalFromCtx(r); ok && p.UserID > 0 {
		s.pwdLimit.reset(fmt.Sprintf("%s%d", pwdLimitUIDPrefix, p.UserID))
	}
}

// POST /api/auth/login — validates username/password against local users and
// returns a session-backed JWT.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	s.login(w, r, pg.GetLocalUserByUsername)
}

// login is authLogin past the data-source check; lookupUser is
// pg.GetLocalUserByUsername, a parameter so tests can run it without
// PostgreSQL. Every attempt counts against the caller's IP (s.loginLimit,
// keyed by clientIP) and a successful one clears it. There is no per-account
// lockout and no password length check here. Unknown users, disabled users,
// non-local users, and wrong passwords all run a cost-10 bcrypt compare and
// share the exact same 401 response to prevent username enumeration.
func (s *Server) login(w http.ResponseWriter, r *http.Request, lookupUser func(string) (*db.User, error)) {
	ip := clientIP(r, s.trustedProxies)
	if wait := s.loginLimit.allow(ip); wait > 0 {
		secs := int((wait + time.Second - 1) / time.Second)
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeErr(w, 429, fmt.Sprintf("Too many login attempts, try again in %d seconds", secs))
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	// The global password version is read before the user lookup. A global
	// rotation that commits after the lookup also applies a new version, so a
	// racing login gets a token at the old version, which is rejected.
	if s.pwdState.Load() == pwdUnreadable {
		s.loadPasswordVersion()
	}
	if s.pwdState.Load() == pwdUnreadable {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	version := s.pwdVersion.Load()

	username := strings.TrimSpace(req.Username)
	var u *db.User
	var err error
	if username != "" {
		u, err = lookupUser(username)
		if err != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
	}
	if u == nil || u.Source != db.UserSourceLocal || u.PasswordHash == "" || u.DisabledAt != nil {
		_ = loginBcryptCompare(dummyBcryptHash, []byte(req.Password))
		writeErr(w, 401, "Incorrect username or password")
		return
	}
	if err := loginBcryptCompare([]byte(u.PasswordHash), []byte(req.Password)); err != nil {
		writeErr(w, 401, "Incorrect username or password")
		return
	}
	s.loginLimit.reset(ip)
	tok, err := s.issueSessionForUser(r, u, version)
	if err != nil {
		if errors.Is(err, errAccountDisabled) {
			writeErr(w, 401, "Incorrect username or password")
			return
		}
		issueSessionFailed(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"token": tok})
}
