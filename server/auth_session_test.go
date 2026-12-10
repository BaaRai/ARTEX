package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/db"
)

// signJWT and signJWTVersion issue a legacy token: no jti, as releases before
// session rows did, issued a minute before this process started. Test-only,
// so the server itself cannot issue one.
func signJWT(key []byte) (string, error) {
	return signJWTVersion(key, 0)
}

func signJWTVersion(key []byte, version int64) (string, error) {
	iat := legacyIssuedBefore.Add(-time.Minute)
	return signLegacyJWT(key, version, jwt.NewNumericDate(iat), jwt.NewNumericDate(iat.Add(jwtTTL)))
}

func signLegacyJWT(key []byte, version int64, iat, exp *jwt.NumericDate) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, sessionClaims{
		Pwd: version,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    jwtIssuer,
			Audience:  jwt.ClaimStrings{jwtAudience},
			Subject:   artexUsername,
			ExpiresAt: exp,
			IssuedAt:  iat,
		},
	}).SignedString(key)
}

// memSessions is an in-memory sessionStore. err, when set, fails every call.
// onGet, when set, runs inside GetSession after the row is read.
type memSessions struct {
	mu      sync.Mutex
	users   map[string]*db.User
	rows    map[string]*db.UserSession
	gets    int
	touches int
	err     error
	onGet   func(id string)
}

func newMemSessions() *memSessions {
	return &memSessions{
		users: map[string]*db.User{
			strings.ToLower(artexUsername): {
				ID:           1,
				Username:     artexUsername,
				Source:       db.UserSourceLocal,
				Role:         db.RoleAdmin,
				IsBreakGlass: true,
			},
		},
		rows: map[string]*db.UserSession{},
	}
}

func (m *memSessions) GetUserByUsername(username string) (*db.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	if u, ok := m.users[strings.ToLower(strings.TrimSpace(username))]; ok {
		c := *u
		return &c, nil
	}
	return nil, nil
}

func (m *memSessions) GetLocalUserByUsername(username string) (*db.User, error) {
	u, err := m.GetUserByUsername(username)
	if err != nil || u == nil || u.Source != db.UserSourceLocal {
		return nil, err
	}
	return u, nil
}

func (m *memSessions) CreateSession(id string, userID int64, exp time.Time, ua, ip string) (*db.UserSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	username := artexUsername
	role := db.RoleAdmin
	for _, u := range m.users {
		if u.ID == userID {
			username = u.Username
			role = u.Role
			break
		}
	}
	s := &db.UserSession{
		ID:        id,
		UserID:    userID,
		ExpiresAt: exp,
		UserAgent: ua,
		ClientIP:  ip,
		Username:  username,
		UserRole:  role,
	}
	m.rows[id] = s
	return s, nil
}

func (m *memSessions) GetSession(id string) (*db.UserSession, error) {
	m.mu.Lock()
	m.gets++
	if m.err != nil {
		m.mu.Unlock()
		return nil, m.err
	}
	var row *db.UserSession
	if s, ok := m.rows[id]; ok {
		c := *s
		for _, u := range m.users {
			if u.ID == c.UserID {
				c.Username = u.Username
				c.UserRole = u.Role
				c.UserDisabled = u.DisabledAt != nil
				break
			}
		}
		row = &c
	}
	onGet := m.onGet
	m.mu.Unlock()
	if onGet != nil {
		onGet(id)
	}
	return row, nil
}

func (m *memSessions) counts() (gets, touches int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.gets, m.touches
}

func (m *memSessions) TouchSession(id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.touches++
	s, ok := m.rows[id]
	return ok && s.Active(time.Now()), m.err
}

func (m *memSessions) RevokeSession(id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.rows[id]; ok && s.RevokedAt == nil {
		now := time.Now()
		s.RevokedAt = &now
		return true, m.err
	}
	return false, m.err
}

func (m *memSessions) DeleteExpiredSessions() (int64, error) { return 0, m.err }

// resetAuthUsersForTest resets the shared test database's users table to the
// fresh-install state (seeded passwordless break-glass ARTEX admin only) so
// authInit / setup tests do not collide across runs.
func resetAuthUsersForTest(t *testing.T, pg *db.DB) {
	t.Helper()
	if _, err := pg.Exec(`DELETE FROM users WHERE lower(username) <> 'artex'`); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`INSERT INTO users (username, display_name, source, is_break_glass, role)
VALUES ('ARTEX', 'ARTEX', 'local', TRUE, 'admin')
ON CONFLICT ((lower(username))) DO UPDATE
SET username='ARTEX', display_name='ARTEX', password_hash=NULL, source='local',
    is_break_glass=TRUE, role='admin', disabled_at=NULL, updated_at=now()`); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`DELETE FROM user_sessions`); err != nil {
		t.Fatal(err)
	}
}

// sessionTestServer returns a Server backed by PostgreSQL, with its own
// password version key and ARTEX initialized, and a login function.
func sessionTestServer(t *testing.T) (*Server, func() string) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	resetAuthUsersForTest(t, m.pg)
	stamp := time.Now().UnixNano()
	s := &Server{
		m:              m,
		jwtKey:         []byte("0123456789abcdef0123456789abcdef"),
		loginLimit:     newLoginLimiter(time.Now),
		pwdLimit:       newLoginLimiter(time.Now),
		authHashKey:    fmt.Sprintf("test.password_hash.%d", stamp),
		authVersionKey: fmt.Sprintf("test.password_version.%d", stamp),
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1 OR key=$2`, s.authHashKey, s.authVersionKey)
		resetAuthUsersForTest(t, m.pg)
	})
	s.setupToken = "setup-ok"
	w := httptest.NewRecorder()
	s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", strings.NewReader(`{"password":"correct-horse-1","setup_token":"setup-ok"}`)))
	if w.Code != 200 {
		t.Fatalf("init status=%d body=%s", w.Code, w.Body.String())
	}
	login := func() string {
		t.Helper()
		r := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"ARTEX","password":"correct-horse-1"}`))
		r.Header.Set("User-Agent", "session-test")
		r.RemoteAddr = "192.0.2.7:1234"
		w := httptest.NewRecorder()
		s.authLogin(w, r)
		if w.Code != 200 {
			t.Fatalf("login status=%d body=%s", w.Code, w.Body.String())
		}
		var out struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Token == "" {
			t.Fatalf("login token: %v body=%s", err, w.Body.String())
		}
		return out.Token
	}
	return s, login
}

// protectedStatus runs a request with token through requireAuth.
func protectedStatus(s *Server, token string) int {
	w := httptest.NewRecorder()
	s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
	})).ServeHTTP(w, requestWithToken("GET", "/api/tasks", token))
	return w.Code
}

func logoutStatus(s *Server, token string) int {
	w := httptest.NewRecorder()
	s.authLogout(w, requestWithToken("POST", "/api/auth/logout", token))
	return w.Code
}

func tokenJTI(t *testing.T, s *Server, token string) string {
	t.Helper()
	claims, ok := parseSessionJWT(token, s.jwtKey)
	if !ok || claims.ID == "" {
		t.Fatalf("token has no jti (ok=%v)", ok)
	}
	return claims.ID
}

func TestLoginCreatesSessionRow(t *testing.T) {
	s, login := sessionTestServer(t)
	tok := login()
	jti := tokenJTI(t, s, tok)
	claims, _ := parseSessionJWT(tok, s.jwtKey)
	row, err := s.m.pg.GetSession(jti)
	if err != nil || row == nil {
		t.Fatalf("session row: %v, %v", row, err)
	}
	if !row.ExpiresAt.Equal(claims.ExpiresAt.Time) || row.UserAgent != "session-test" || row.ClientIP != "192.0.2.7" {
		t.Errorf("row = %+v, want expiry %v, the user agent and the client IP", row, claims.ExpiresAt.Time)
	}
	if u, _ := s.m.pg.GetUserByUsername(artexUsername); u == nil || row.UserID != u.ID {
		t.Errorf("row user = %d, want the ARTEX user", row.UserID)
	}
	if got := protectedStatus(s, tok); got != 200 {
		t.Fatalf("fresh session: status %d", got)
	}
}

func TestRevokedOrExpiredSessionIsRejected(t *testing.T) {
	s, login := sessionTestServer(t)

	revoked := login()
	if _, err := s.m.pg.RevokeSession(tokenJTI(t, s, revoked)); err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(s, revoked); got != 401 {
		t.Errorf("revoked session: status %d, want 401", got)
	}

	// The JWT is still valid for days; the row's expiry decides.
	expired := login()
	if _, err := s.m.pg.Exec(`UPDATE user_sessions SET expires_at=now() - interval '1 minute' WHERE id=$1`, tokenJTI(t, s, expired)); err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(s, expired); got != 401 {
		t.Errorf("expired session row: status %d, want 401", got)
	}

	// A well-signed token whose jti has no row.
	exp := time.Now().Add(time.Hour)
	forged, err := signSessionJWT(s.jwtKey, s.pwdVersion.Load(), "no-such-session", exp)
	if err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(s, forged); got != 401 {
		t.Errorf("unknown session: status %d, want 401", got)
	}
}

func TestLogoutRevokesSession(t *testing.T) {
	s, login := sessionTestServer(t)
	tok := login()
	other := login()
	if got := logoutStatus(s, tok); got != 204 {
		t.Fatalf("logout: status %d, want 204", got)
	}
	if row, _ := s.m.pg.GetSession(tokenJTI(t, s, tok)); row == nil || row.RevokedAt == nil {
		t.Fatalf("row after logout = %+v, want revoked", row)
	}
	if got := protectedStatus(s, tok); got != 401 {
		t.Errorf("after logout: status %d, want 401", got)
	}
	if got := logoutStatus(s, tok); got != 401 {
		t.Errorf("second logout: status %d, want 401", got)
	}
	if got := protectedStatus(s, other); got != 200 {
		t.Errorf("another session after logout: status %d, want 200", got)
	}
}

func TestLogoutRejectsInvalidToken(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	other, err := signJWT([]byte("another-key-another-key-another-k"))
	if err != nil {
		t.Fatal(err)
	}
	for name, tok := range map[string]string{"none": "", "garbage": "not-a-jwt", "foreign key": other} {
		if got := logoutStatus(s, tok); got != 401 {
			t.Errorf("%s: status %d, want 401", name, got)
		}
	}
}

// A token issued before session rows has no jti: it keeps working, and
// logout answers 204 with nothing to revoke.
func TestLegacyTokenStillAccepted(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	legacy, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(s, legacy); got != 200 {
		t.Errorf("legacy token: status %d, want 200", got)
	}
	if got := logoutStatus(s, legacy); got != 204 {
		t.Errorf("legacy logout: status %d, want 204", got)
	}
	if got := protectedStatus(s, legacy); got != 200 {
		t.Errorf("legacy token after logout: status %d, want 200", got)
	}
}

func TestPasswordChangeRevokesSessions(t *testing.T) {
	s, login := sessionTestServer(t)
	tok := login()
	other := login()
	r := httptest.NewRequest("POST", "/api/auth/change-password", strings.NewReader(`{"old_password":"correct-horse-1","new_password":"correct-horse-2"}`))
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	s.authChangePassword(w, r)
	if w.Code != 200 {
		t.Fatalf("change status=%d body=%s", w.Code, w.Body.String())
	}
	for _, x := range []string{tok, other} {
		if row, _ := s.m.pg.GetSession(tokenJTI(t, s, x)); row == nil || row.RevokedAt == nil {
			t.Errorf("row after password change = %+v, want revoked", row)
		}
		if got := protectedStatus(s, x); got != 401 {
			t.Errorf("after password change: status %d, want 401", got)
		}
	}
}

// A password change applied between a login's hash read and its token does
// not give that login a token valid after the change: the version is read
// before the hash.
func TestLoginRacingPasswordChangeGetsOldVersion(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("correct-horse-1"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), loginLimit: newLoginLimiter(time.Now), sessions: newMemSessions()}
	s.applyPasswordVersion(1)
	lookupUser := func(string) (*db.User, error) {
		// The global epoch change commits and is applied right after this read.
		defer func() {
			s.applyPasswordVersion(2)
			s.sessCache.revokedAll()
		}()
		return &db.User{
			ID:           1,
			Username:     artexUsername,
			Source:       db.UserSourceLocal,
			Role:         db.RoleAdmin,
			PasswordHash: string(hash),
		}, nil
	}
	w := httptest.NewRecorder()
	s.login(w, httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"ARTEX","password":"correct-horse-1"}`)), lookupUser)
	if w.Code != 200 {
		t.Fatalf("login status=%d body=%s", w.Code, w.Body.String())
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Token == "" {
		t.Fatalf("login token: %v body=%s", err, w.Body.String())
	}
	if s.sessionOK(out.Token) {
		t.Fatal("a login that matched the old password got a token valid after the change")
	}
}

// A failed session lookup never accepts the token: requireAuth answers 503
// and sessionOK is false.
func TestSessionStoreErrorFailsClosed(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0)
	if err != nil {
		t.Fatal(err)
	}
	store.err = errors.New("db down")
	if got := protectedStatus(s, tok); got != 503 {
		t.Errorf("store error: status %d, want 503", got)
	}
	if s.sessionOK(tok) {
		t.Error("sessionOK accepted a token while the store failed")
	}
	if got := logoutStatus(s, tok); got != 503 {
		t.Errorf("logout on store error: status %d, want 503", got)
	}
	if _, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0); err == nil {
		t.Error("a session was issued while the store failed")
	}
	// No store at all: a jti token is rejected.
	if (&Server{jwtKey: s.jwtKey}).sessionOK(tok) {
		t.Error("sessionOK accepted a jti token without a session store")
	}
}

// Session rows are read at most once per sessionRecheck and touched at most
// once per sessionTouchInterval, however many requests use the token.
func TestSessionReadsAndTouchesLimited(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0)
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if !s.sessionOK(tok) {
			t.Fatal("session rejected")
		}
	}
	if gets, touches := store.counts(); gets != 1 || touches != 1 {
		t.Errorf("gets=%d touches=%d after 5 checks, want 1 and 1", gets, touches)
	}

	var c sessionCache
	now := time.Now()
	if !c.touchDue("a", now) || c.touchDue("a", now.Add(30*time.Second)) || !c.touchDue("a", now.Add(sessionTouchInterval)) {
		t.Error("touch not limited to once per interval")
	}
	c.remember("b", c.generation(), now, now.Add(time.Hour))
	if !c.fresh("b", now.Add(sessionRecheck-time.Millisecond)) || c.fresh("b", now.Add(sessionRecheck)) {
		t.Error("an active row is not trusted for exactly sessionRecheck")
	}
	c.remember("c", c.generation(), now, now.Add(time.Millisecond))
	if c.fresh("c", now.Add(time.Millisecond)) {
		t.Error("a row is trusted past its expiry")
	}
	for i := range sessionCacheMax + 10 {
		c.touchDue(fmt.Sprint("s", i), now)
	}
	if n := len(c.entries); n > sessionCacheMax {
		t.Errorf("cache holds %d entries, want at most %d", n, sessionCacheMax)
	}
}

// A revocation written by another process (rotate-secrets, reset-password.sh)
// is seen once sessionRecheck has passed.
func TestSessionRevokedElsewhereSeenAfterRecheck(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0)
	if err != nil {
		t.Fatal(err)
	}
	if !s.sessionOK(tok) {
		t.Fatal("session rejected")
	}
	if _, err := store.RevokeSession(tokenJTI(t, s, tok)); err != nil {
		t.Fatal(err)
	}
	expireCacheEntries(s) // as if sessionRecheck had passed
	if s.sessionOK(tok) {
		t.Error("a session revoked by another process is still accepted after sessionRecheck")
	}
}

// expireCacheEntries makes every cached session check stale, as if
// sessionRecheck had passed, without changing when the rows were touched.
func expireCacheEntries(s *Server) {
	s.sessCache.mu.Lock()
	defer s.sessCache.mu.Unlock()
	for id, e := range s.sessCache.entries {
		e.activeUntil = time.Now().Add(-time.Millisecond)
		s.sessCache.entries[id] = e
	}
}

// A check that read the row before a logout in this process does not put the
// session back into the cache (the generation guard in remember). The first
// check touches the row, so the second one has no touch due: without the
// guard nothing else would see the revocation.
func TestLogoutDuringCheckNotCached(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0)
	if err != nil {
		t.Fatal(err)
	}
	jti := tokenJTI(t, s, tok)
	if !s.sessionOK(tok) {
		t.Fatal("session rejected")
	}
	expireCacheEntries(s)
	var once sync.Once
	store.onGet = func(id string) {
		// The row was read active; a logout lands before the check finishes.
		once.Do(func() {
			if _, err := store.RevokeSession(id); err != nil {
				t.Error(err)
			}
			s.sessCache.revoked(id)
		})
	}
	s.sessionOK(tok) // may answer true: it read the row before the revocation
	store.onGet = nil
	if _, touches := store.counts(); touches != 1 {
		t.Fatalf("touches = %d, want 1: the second check must not touch", touches)
	}
	if s.sessCache.fresh(jti, time.Now()) {
		t.Fatal("a session revoked during the check was cached")
	}
	if s.sessionOK(tok) {
		t.Error("a session revoked during an earlier check is accepted")
	}
}

// A revocation written by another process between the row read and the
// touch rejects the check and is not cached: the touch finds the row revoked.
func TestSessionRevokedBeforeTouchRejected(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0)
	if err != nil {
		t.Fatal(err)
	}
	jti := tokenJTI(t, s, tok)
	store.onGet = func(id string) {
		// The row was read active; another process revokes it before the touch.
		if _, err := store.RevokeSession(id); err != nil {
			t.Error(err)
		}
	}
	if s.sessionOK(tok) {
		t.Error("a session revoked between the read and the touch is accepted")
	}
	store.onGet = nil
	if _, touches := store.counts(); touches != 1 {
		t.Fatalf("touches = %d, want 1", touches)
	}
	if s.sessCache.fresh(jti, time.Now()) {
		t.Error("a session revoked before the touch was cached")
	}
}

// When the cache is full it keeps the entries still in use (trusted or
// recently touched) and drops the stale ones.
func TestSessionCacheKeepsInUseEntries(t *testing.T) {
	var c sessionCache
	now := time.Now()
	stale := now.Add(-2 * sessionTouchInterval)
	for i := range sessionCacheMax - 10 {
		c.touchDue(fmt.Sprint("stale", i), stale)
	}
	for i := range 10 {
		id := fmt.Sprint("live", i)
		c.touchDue(id, now)
		c.remember(id, c.generation(), now, now.Add(time.Hour))
	}
	c.touchDue("new", now) // the cache is full: this prunes it
	if n := len(c.entries); n != 11 {
		t.Errorf("cache holds %d entries after pruning, want the 10 in use and the new one", n)
	}
	for i := range 10 {
		if !c.fresh(fmt.Sprint("live", i), now) {
			t.Errorf("in-use entry live%d was dropped", i)
		}
	}
}

// sessionUserAgent cuts to userAgentMaxBytes on a character boundary and
// drops control, format and line/paragraph separator characters.
func TestSessionUserAgent(t *testing.T) {
	ua := func(v string) string {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("User-Agent", v)
		return sessionUserAgent(r)
	}
	long := strings.Repeat("a", userAgentMaxBytes-1) + "é" // é crosses the limit
	if got := ua(long); got != strings.Repeat("a", userAgentMaxBytes-1) {
		t.Errorf("cut: got %d bytes, want %d without a broken character", len(got), userAgentMaxBytes-1)
	}
	if got := ua("Mozilla\u202e/5.0\u2028x\u2029y\u200bz\x7f\tq"); got != "Mozilla/5.0xyzq" {
		t.Errorf("filtered = %q, want %q", got, "Mozilla/5.0xyzq")
	}
	if got := ua("Firefox/1.0 (Ünïcode)"); got != "Firefox/1.0 (Ünïcode)" {
		t.Errorf("plain text changed: %q", got)
	}
}

// Legacy tokens (no jti) are accepted only in the shape earlier releases
// issued: issued before this process started, with exp at most jwtTTL after
// iat.
func TestLegacyTokenShape(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	// Process start an hour ago, so a token can be issued after it and
	// still before now.
	prevStart := legacyIssuedBefore
	legacyIssuedBefore = time.Now().Add(-time.Hour)
	t.Cleanup(func() { legacyIssuedBefore = prevStart })
	before := legacyIssuedBefore.Add(-time.Minute)
	after := legacyIssuedBefore.Add(30 * time.Minute)
	cases := map[string]struct {
		iat, exp *jwt.NumericDate
		ok       bool
	}{
		"as issued":            {jwt.NewNumericDate(before), jwt.NewNumericDate(before.Add(jwtTTL)), true},
		"issued after start":   {jwt.NewNumericDate(after), jwt.NewNumericDate(after.Add(time.Hour)), false},
		"no iat":               {nil, jwt.NewNumericDate(time.Now().Add(time.Hour)), false},
		"no exp":               {jwt.NewNumericDate(before), nil, false},
		"lifetime over jwtTTL": {jwt.NewNumericDate(before), jwt.NewNumericDate(before.Add(jwtTTL + time.Hour)), false},
		"expired":              {jwt.NewNumericDate(before.Add(-jwtTTL)), jwt.NewNumericDate(before.Add(-time.Second)), false},
	}
	for name, c := range cases {
		tok, err := signLegacyJWT(s.jwtKey, 0, c.iat, c.exp)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.sessionOK(tok); got != c.ok {
			t.Errorf("%s: accepted=%v, want %v", name, got, c.ok)
		}
	}
	// A session token without exp is refused too.
	noExp, err := jwt.NewWithClaims(jwt.SigningMethodHS256, sessionClaims{RegisteredClaims: jwt.RegisteredClaims{
		Issuer: jwtIssuer, Audience: jwt.ClaimStrings{jwtAudience}, Subject: artexUsername, ID: "sid",
	}}).SignedString(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parseSessionJWT(noExp, s.jwtKey); ok {
		t.Error("a token without exp was parsed as valid")
	}
}

// The first-time setup answers with a session token backed by a row, and
// revokes sessions left from an earlier password.
func TestInitCreatesSessionAndRevokesOldOnes(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	resetAuthUsersForTest(t, m.pg)
	u, err := m.pg.GetUserByUsername(artexUsername)
	if err != nil || u == nil {
		t.Fatalf("ARTEX user: %v, %v", u, err)
	}
	old := fmt.Sprintf("old-session-%d", time.Now().UnixNano())
	if _, err := m.pg.CreateSession(old, u.ID, time.Now().Add(time.Hour), "", ""); err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().UnixNano()
	s := &Server{
		m:              m,
		jwtKey:         []byte("0123456789abcdef0123456789abcdef"),
		authHashKey:    fmt.Sprintf("test.password_hash.%d", stamp),
		authVersionKey: fmt.Sprintf("test.password_version.%d", stamp),
		setupToken:     "setup-ok",
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1 OR key=$2`, s.authHashKey, s.authVersionKey)
		resetAuthUsersForTest(t, m.pg)
	})
	w := httptest.NewRecorder()
	s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", strings.NewReader(`{"password":"correct-horse-1","setup_token":"setup-ok"}`)))
	if w.Code != 200 {
		t.Fatalf("init status=%d body=%s", w.Code, w.Body.String())
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if row, err := m.pg.GetSession(tokenJTI(t, s, out.Token)); err != nil || row == nil || !row.Active(time.Now()) {
		t.Errorf("init session row = %+v, %v; want an active row", row, err)
	}
	if got := protectedStatus(s, out.Token); got != 200 {
		t.Errorf("init token: status %d, want 200", got)
	}
	if row, _ := m.pg.GetSession(old); row == nil || row.RevokedAt == nil {
		t.Errorf("session from before init = %+v, want revoked", row)
	}
}

// change-password answers 503, not 401, when the session store fails: the
// console treats a 401 as a lost session.
func TestChangePasswordStoreErrorIs503(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store, pwdLimit: newLoginLimiter(time.Now)}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0)
	if err != nil {
		t.Fatal(err)
	}
	store.err = errors.New("db down")
	r := httptest.NewRequest("POST", "/api/auth/change-password", strings.NewReader(`{"old_password":"a","new_password":"b"}`))
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	s.m = &Manager{pg: &db.DB{}}
	s.authChangePassword(w, r)
	if w.Code != 503 {
		t.Errorf("status %d, want 503", w.Code)
	}
}

// An open log stream closes once its session is signed out.
func TestStreamLogsStopsAfterLogout(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor := logSink.recent(0, 1)
	ready := make(chan struct{})
	var once sync.Once
	w := &flushNotify{ResponseWriter: httptest.NewRecorder(), notify: func() {
		once.Do(func() { close(ready) })
	}}
	done := make(chan struct{})
	go func() {
		s.streamLogs(w, requestWithToken("GET", fmt.Sprintf("/api/logs/stream?since=%d", cursor), tok))
		close(done)
	}()
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("log stream did not start")
	}
	if got := logoutStatus(s, tok); got != 204 {
		t.Fatalf("logout: status %d, want 204", got)
	}
	logSink.add(LogLine{Text: "after logout"})
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("log stream stayed open after logout")
	}
}

// A disabled user's token is refused: at once when the caller drops the
// session cache after DisableUser, and within sessionRecheck when the user
// was disabled by another process without revoking the sessions. Login then
// answers 403.
func TestDisabledUserSessionRejected(t *testing.T) {
	s, login := sessionTestServer(t)
	artex, err := s.m.pg.GetUserByUsername(artexUsername)
	if err != nil || artex == nil {
		t.Fatalf("ARTEX user: %v, %v", artex, err)
	}
	// ARTEX is the last break-glass user; a second one lets DisableUser run.
	spare, err := s.m.pg.CreateUser(db.NewUser{Username: fmt.Sprintf("spare-break-glass-%d", time.Now().UnixNano())})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`UPDATE users SET disabled_at=NULL WHERE id=$1`, artex.ID)
		_, _ = s.m.pg.Exec(`DELETE FROM users WHERE id=$1`, spare.ID)
	})
	if _, err := s.m.pg.Exec(`UPDATE users SET is_break_glass=TRUE WHERE id=$1`, spare.ID); err != nil {
		t.Fatal(err)
	}

	tok := login()
	if got := protectedStatus(s, tok); got != 200 {
		t.Fatalf("before disable: status %d", got)
	}
	if ok, err := s.m.pg.DisableUser(artex.ID); !ok || err != nil {
		t.Fatalf("DisableUser = %v, %v", ok, err)
	}
	s.sessCache.revokedAll()
	if got := protectedStatus(s, tok); got != 401 {
		t.Errorf("after DisableUser: status %d, want 401", got)
	}

	// Disabled by another process, sessions not revoked: the row read joins
	// users, so the token fails once the cached check ages out.
	if _, err := s.m.pg.Exec(`UPDATE users SET disabled_at=NULL WHERE id=$1`, artex.ID); err != nil {
		t.Fatal(err)
	}
	tok2 := login()
	if got := protectedStatus(s, tok2); got != 200 {
		t.Fatalf("re-enabled: status %d", got)
	}
	if _, err := s.m.pg.Exec(`UPDATE users SET disabled_at=now() WHERE id=$1`, artex.ID); err != nil {
		t.Fatal(err)
	}
	expireCacheEntries(s)
	if got := protectedStatus(s, tok2); got != 401 {
		t.Errorf("disabled elsewhere, after sessionRecheck: status %d, want 401", got)
	}

	r := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"ARTEX","password":"correct-horse-1"}`))
	r.RemoteAddr = "192.0.2.8:1234"
	w := httptest.NewRecorder()
	s.authLogin(w, r)
	if w.Code != 401 {
		t.Errorf("login of a disabled user: status %d, want 401", w.Code)
	}
}

// Running the first-time setup again (the password cleared by hand) does not
// restart the password version: a token bound to the earlier password, such
// as a token from before session rows, which has no row to revoke, stays
// rejected.
func TestSetupAgainKeepsVersionIncreasing(t *testing.T) {
	s, _ := sessionTestServer(t)
	v1 := s.pwdVersion.Load()
	old, err := signJWTVersion(s.jwtKey, v1)
	if err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(s, old); got != 200 {
		t.Fatalf("legacy token before the reset: status %d", got)
	}
	if _, err := s.m.pg.Exec(`UPDATE users SET password_hash=NULL WHERE source='local'`); err != nil {
		t.Fatal(err)
	}
	s.setupToken = "setup-ok"
	w := httptest.NewRecorder()
	s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", strings.NewReader(`{"password":"correct-horse-9","setup_token":"setup-ok"}`)))
	if w.Code != 200 {
		t.Fatalf("second init status=%d body=%s", w.Code, w.Body.String())
	}
	if v2 := s.pwdVersion.Load(); v2 <= v1 {
		t.Errorf("version after second setup = %d, want more than %d", v2, v1)
	}
	if got := protectedStatus(s, old); got != 401 {
		t.Errorf("legacy token after the second setup: status %d, want 401", got)
	}
}

// installUsersWriteFailTrigger causes any UPDATE on users to raise a PG error
// until the returned cleanup runs (used to test atomic rollback & error hiding).
func installUsersWriteFailTrigger(t *testing.T, pg *db.DB) func() {
	t.Helper()
	if _, err := pg.Exec(`CREATE OR REPLACE FUNCTION test_fail_users_update() RETURNS trigger AS $$
BEGIN
	RAISE EXCEPTION 'simulated users write failure';
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_test_fail_users_update ON users;
CREATE TRIGGER trg_test_fail_users_update BEFORE UPDATE ON users FOR EACH ROW EXECUTE FUNCTION test_fail_users_update();`); err != nil {
		t.Fatal(err)
	}
	cleanup := func() {
		_, _ = pg.Exec(`DROP TRIGGER IF EXISTS trg_test_fail_users_update ON users; DROP FUNCTION IF EXISTS test_fail_users_update();`)
	}
	t.Cleanup(cleanup)
	return cleanup
}

// A failed password write answers a fixed message; the database error stays
// in the log.
func TestPasswordSaveErrorNotLeaked(t *testing.T) {
	s, login := sessionTestServer(t)
	tok := login()
	removeTrigger := installUsersWriteFailTrigger(t, s.m.pg)
	defer removeTrigger()
	r := httptest.NewRequest("POST", "/api/auth/change-password", strings.NewReader(`{"old_password":"correct-horse-1","new_password":"correct-horse-2"}`))
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	s.authChangePassword(w, r)
	var out struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != 500 || out.Error != "Save failed" {
		t.Errorf("status=%d error=%q, want 500 and \"Save failed\"", w.Code, out.Error)
	}
}

// Handlers behind requireAuth get the validated claims: approver uses them
// instead of checking the session a second time.
func TestRequireAuthPassesClaims(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0)
	if err != nil {
		t.Fatal(err)
	}
	var who string
	var claims *sessionClaims
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims = requestClaims(r)
		store.err = errors.New("db down") // a second check would fail now
		who = s.approver(r)
	}))
	h.ServeHTTP(httptest.NewRecorder(), requestWithToken("POST", "/api/tasks/1/x", tok))
	if claims == nil || claims.ID != tokenJTI(t, s, tok) || who != artexUsername {
		t.Errorf("claims=%+v approver=%q, want the token's claims and %q", claims, who, artexUsername)
	}
}

// An open activity stream closes at its next event once its session is
// signed out.
func TestStreamActivityStopsAfterLogout(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("activity stream logout", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := strconv.ParseInt(task.ID, 10, 64); err == nil {
		t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0)
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	var once sync.Once
	w := &flushNotify{ResponseWriter: httptest.NewRecorder(), notify: func() {
		once.Do(func() { close(ready) })
	}}
	done := make(chan struct{})
	go func() {
		s.streamActivity(w, requestWithToken("GET", "/api/activity/stream?task="+task.ID, tok))
		close(done)
	}()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("activity stream did not start")
	}
	if got := logoutStatus(s, tok); got != 204 {
		t.Fatalf("logout: status %d, want 204", got)
	}
	s.engine.Broadcaster().Publish(task.ID, db.Activity{ID: 1 << 40})
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("activity stream stayed open after logout")
	}
}
