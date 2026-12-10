package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/db"
)

func newUsersAPITestServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	if m.pg == nil {
		m.Close()
		db.SkipNoPG(t)
	}
	resetAuthUsersForTest(t, m.pg)
	stamp := time.Now().UnixNano()
	ctx, cancel := context.WithCancel(context.Background())
	td := t.TempDir()
	s := New(ctx, m, td, td, td)
	s.authVersionKey = fmt.Sprintf("test.users_api.version.%d", stamp)
	t.Cleanup(func() {
		stopTestServer(t, s, cancel)
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, s.authVersionKey)
		resetAuthUsersForTest(t, m.pg)
		_ = m.Close()
	})
	return s, s.Handler()
}

func doAuthedJSON(t *testing.T, h http.Handler, method, path, tok, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func decodeToken(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Token == "" {
		t.Fatalf("expected token in body=%s (err=%v)", w.Body.String(), err)
	}
	return out.Token
}

func TestMultiUserLoginDummyBcryptAndAuthMe(t *testing.T) {
	s, h := newUsersAPITestServer(t)

	// Setup rejects usernames containing ':' (cannot collide with telegram:<uid>).
	s.setupMu.Lock()
	s.setupToken = "init-tok-1"
	s.setupMu.Unlock()
	w := doAuthedJSON(t, h, "POST", "/api/auth/init", "",
		`{"username":"telegram:12345","password":"correct-horse-1","setup_token":"init-tok-1"}`)
	if w.Code != 400 {
		t.Fatalf("init with colon username: status=%d want 400; body=%s", w.Code, w.Body.String())
	}

	// First-run /setup creates the local break-glass admin and issues a session token.
	w = doAuthedJSON(t, h, "POST", "/api/auth/init", "",
		`{"username":"alice","password":"correct-horse-1","setup_token":"init-tok-1"}`)
	if w.Code != 200 {
		t.Fatalf("init alice: status=%d body=%s", w.Code, w.Body.String())
	}
	aliceTok := decodeToken(t, w)

	// A second /setup call is always rejected (403).
	s.setupMu.Lock()
	s.setupToken = "init-tok-2"
	s.setupMu.Unlock()
	if w := doAuthedJSON(t, h, "POST", "/api/auth/init", "",
		`{"username":"eve","password":"correct-horse-2","setup_token":"init-tok-2"}`); w.Code != 403 {
		t.Fatalf("second /setup: status=%d want 403; body=%s", w.Code, w.Body.String())
	}

	// GET /api/auth/me requires a session and reflects the caller's real identity & role.
	if w := doAuthedJSON(t, h, "GET", "/api/auth/me", "", ""); w.Code != 401 {
		t.Fatalf("GET /api/auth/me unauthed: status=%d want 401", w.Code)
	}
	w = doAuthedJSON(t, h, "GET", "/api/auth/me", aliceTok, "")
	if w.Code != 200 {
		t.Fatalf("GET /api/auth/me (admin): status=%d body=%s", w.Code, w.Body.String())
	}
	var me struct {
		ID       int64  `json:"id"`
		Username string `json:"username"`
		Role     string `json:"role"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &me); err != nil || me.Username != "alice" || me.Role != RoleAdmin || me.ID <= 0 {
		t.Fatalf("unexpected /api/auth/me payload: %s", w.Body.String())
	}

	// Create a readonly user (bob), a disabled user (carol), and an SSO-only user.
	w = doAuthedJSON(t, h, "POST", "/api/users", aliceTok,
		`{"username":"bob","password":"bob-password-123","role":"readonly"}`)
	if w.Code != 201 {
		t.Fatalf("create bob: status=%d body=%s", w.Code, w.Body.String())
	}
	w = doAuthedJSON(t, h, "POST", "/api/users", aliceTok,
		`{"username":"carol","password":"carol-password-123","role":"readonly"}`)
	if w.Code != 201 {
		t.Fatalf("create carol: status=%d body=%s", w.Code, w.Body.String())
	}
	var carol userDTO
	if err := json.Unmarshal(w.Body.Bytes(), &carol); err != nil {
		t.Fatal(err)
	}
	if w := doAuthedJSON(t, h, "PATCH", fmt.Sprintf("/api/users/%d", carol.ID), aliceTok, `{"disabled":true}`); w.Code != 200 {
		t.Fatalf("disable carol: status=%d body=%s", w.Code, w.Body.String())
	}
	if _, err := s.m.pg.CreateUser(db.NewUser{Username: "sso-only", Source: db.UserSourceOIDC, Role: db.RoleReadOnly}); err != nil {
		t.Fatal(err)
	}

	// Login by username is case-insensitive and /api/auth/me reports the readonly role.
	w = doAuthedJSON(t, h, "POST", "/api/auth/login", "", `{"username":"BOB","password":"bob-password-123"}`)
	if w.Code != 200 {
		t.Fatalf("login BOB: status=%d body=%s", w.Code, w.Body.String())
	}
	bobTok := decodeToken(t, w)
	w = doAuthedJSON(t, h, "GET", "/api/auth/me", bobTok, "")
	if w.Code != 200 {
		t.Fatalf("GET /api/auth/me (readonly): status=%d body=%s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &me); err != nil || me.Username != "bob" || me.Role != RoleReadOnly {
		t.Fatalf("bob /api/auth/me = %s, want username=bob role=readonly", w.Body.String())
	}

	// Unknown username, disabled user, non-local SSO user, and wrong password
	// all run cost-10 bcrypt (dummyBcryptHash for non-authable accounts) and
	// return the exact same 401 body.
	var compareCalls, dummyCalls int
	prevCompare := loginBcryptCompare
	loginBcryptCompare = func(hashedPassword, password []byte) error {
		compareCalls++
		if bytes.Equal(hashedPassword, dummyBcryptHash) {
			dummyCalls++
		}
		return prevCompare(hashedPassword, password)
	}
	t.Cleanup(func() { loginBcryptCompare = prevCompare })

	wUnknown := doAuthedJSON(t, h, "POST", "/api/auth/login", "", `{"username":"nobody","password":"correct-horse-1"}`)
	wDisabled := doAuthedJSON(t, h, "POST", "/api/auth/login", "", `{"username":"carol","password":"carol-password-123"}`)
	wSSO := doAuthedJSON(t, h, "POST", "/api/auth/login", "", `{"username":"sso-only","password":"any-password-123"}`)
	wWrongPw := doAuthedJSON(t, h, "POST", "/api/auth/login", "", `{"username":"alice","password":"wrong-password-1"}`)

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"unknown":  wUnknown,
		"disabled": wDisabled,
		"sso":      wSSO,
		"wrong_pw": wWrongPw,
	} {
		if rec.Code != 401 {
			t.Fatalf("%s login: status=%d want 401; body=%s", name, rec.Code, rec.Body.String())
		}
		if rec.Body.String() != wWrongPw.Body.String() {
			t.Fatalf("%s 401 body=%q differs from wrong_pw=%q", name, rec.Body.String(), wWrongPw.Body.String())
		}
	}
	if compareCalls != 4 || dummyCalls != 3 {
		t.Fatalf("bcrypt compare calls=%d dummy=%d, want 4 and 3", compareCalls, dummyCalls)
	}
	if cost, err := bcrypt.Cost(dummyBcryptHash); err != nil || cost != bcrypt.DefaultCost {
		t.Fatalf("dummyBcryptHash cost=%d err=%v, want %d", cost, err, bcrypt.DefaultCost)
	}
}

func TestUsersAPICRUDGuardsAndNonAdminForbidden(t *testing.T) {
	s, h := newUsersAPITestServer(t)

	s.setupMu.Lock()
	s.setupToken = "crud-setup"
	s.setupMu.Unlock()
	w := doAuthedJSON(t, h, "POST", "/api/auth/init", "",
		`{"username":"admin1","password":"admin1-password-1","setup_token":"crud-setup"}`)
	if w.Code != 200 {
		t.Fatalf("init: %d %s", w.Code, w.Body.String())
	}
	admin1Tok := decodeToken(t, w)

	// GET /api/users never exposes password_hash.
	w = doAuthedJSON(t, h, "GET", "/api/users", admin1Tok, "")
	if w.Code != 200 {
		t.Fatalf("list users: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "password_hash") || strings.Contains(w.Body.String(), "$2a$") {
		t.Fatalf("GET /api/users leaked password hash: %s", w.Body.String())
	}
	var listResp struct {
		Users []userDTO `json:"users"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil || len(listResp.Users) != 1 {
		t.Fatalf("list users decode: %v body=%s", err, w.Body.String())
	}
	admin1 := listResp.Users[0]

	// Self-modify guard: admin1 cannot PATCH or DELETE itself -> 400.
	if w := doAuthedJSON(t, h, "PATCH", fmt.Sprintf("/api/users/%d", admin1.ID), admin1Tok, `{"disabled":true}`); w.Code != 400 {
		t.Fatalf("self disable: status=%d want 400; body=%s", w.Code, w.Body.String())
	}
	if w := doAuthedJSON(t, h, "PATCH", fmt.Sprintf("/api/users/%d", admin1.ID), admin1Tok, `{"role":"readonly"}`); w.Code != 400 {
		t.Fatalf("self demote: status=%d want 400; body=%s", w.Code, w.Body.String())
	}
	if w := doAuthedJSON(t, h, "DELETE", fmt.Sprintf("/api/users/%d", admin1.ID), admin1Tok, ""); w.Code != 400 {
		t.Fatalf("self delete: status=%d want 400; body=%s", w.Code, w.Body.String())
	}

	// Colon username -> 400; case-insensitive duplicate -> 409.
	if w := doAuthedJSON(t, h, "POST", "/api/users", admin1Tok,
		`{"username":"telegram:999","password":"valid-password-1","role":"readonly"}`); w.Code != 400 {
		t.Fatalf("create colon user: status=%d want 400; body=%s", w.Code, w.Body.String())
	}
	if w := doAuthedJSON(t, h, "POST", "/api/users", admin1Tok,
		`{"username":"ADMIN1","password":"another-pass-123","role":"readonly"}`); w.Code != 409 {
		t.Fatalf("duplicate username: status=%d want 409; body=%s", w.Code, w.Body.String())
	}

	// Create readonly viewer.
	w = doAuthedJSON(t, h, "POST", "/api/users", admin1Tok,
		`{"username":"viewer","password":"viewer-pass-1234","role":"readonly"}`)
	if w.Code != 201 {
		t.Fatalf("create viewer: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "password_hash") || strings.Contains(w.Body.String(), "$2a$") {
		t.Fatalf("POST /api/users leaked password hash: %s", w.Body.String())
	}
	var viewer userDTO
	if err := json.Unmarshal(w.Body.Bytes(), &viewer); err != nil {
		t.Fatal(err)
	}

	// Non-admin (readonly) receives 403 on every /api/users* endpoint.
	w = doAuthedJSON(t, h, "POST", "/api/auth/login", "", `{"username":"viewer","password":"viewer-pass-1234"}`)
	if w.Code != 200 {
		t.Fatalf("login viewer: %d %s", w.Code, w.Body.String())
	}
	viewerTok := decodeToken(t, w)
	for _, tc := range []struct {
		method, path, body string
	}{
		{"GET", "/api/users", ""},
		{"POST", "/api/users", `{"username":"u2","password":"password-12345","role":"readonly"}`},
		{"PATCH", fmt.Sprintf("/api/users/%d", admin1.ID), `{"role":"readonly"}`},
		{"POST", fmt.Sprintf("/api/users/%d/reset-password", admin1.ID), `{"new_password":"password-12345"}`},
		{"DELETE", fmt.Sprintf("/api/users/%d", admin1.ID), ""},
	} {
		rec := doAuthedJSON(t, h, tc.method, tc.path, viewerTok, tc.body)
		if rec.Code != 403 {
			t.Errorf("readonly %s %s: status=%d want 403; body=%s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// Last-active-admin guard (409): create a second admin, disable them so
	// admin1 is the sole active admin, then call PATCH/DELETE on admin1 via a
	// direct admin Principal (bypassing self-modify guard while keeping admin1
	// as the sole active admin in PG).
	callAsOtherAdmin := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r = withPrincipal(r, Principal{UserID: 999999, Username: "other-admin", Role: RoleAdmin})
		rec := httptest.NewRecorder()
		s.requirePerm(s.apiRoutes()).ServeHTTP(rec, r)
		return rec
	}
	if w := callAsOtherAdmin("PATCH", fmt.Sprintf("/api/users/%d", admin1.ID), `{"disabled":true}`); w.Code != 409 {
		t.Fatalf("disable last admin: status=%d want 409; body=%s", w.Code, w.Body.String())
	}
	if w := callAsOtherAdmin("PATCH", fmt.Sprintf("/api/users/%d", admin1.ID), `{"role":"readonly"}`); w.Code != 409 {
		t.Fatalf("demote last admin: status=%d want 409; body=%s", w.Code, w.Body.String())
	}
	if w := callAsOtherAdmin("DELETE", fmt.Sprintf("/api/users/%d", admin1.ID), ""); w.Code != 409 {
		t.Fatalf("delete last admin: status=%d want 409; body=%s", w.Code, w.Body.String())
	}

	// Promote viewer to admin -> revokes viewer's old token immediately; admin1 stays alive.
	if w := doAuthedJSON(t, h, "PATCH", fmt.Sprintf("/api/users/%d", viewer.ID), admin1Tok, `{"role":"admin"}`); w.Code != 200 {
		t.Fatalf("promote viewer: %d %s", w.Code, w.Body.String())
	}
	if s.sessionOK(viewerTok) {
		t.Fatal("role change must immediately revoke target user's old session")
	}
	if !s.sessionOK(admin1Tok) {
		t.Fatal("role change on viewer must not revoke admin1's session")
	}

	// Reset password revokes target user's sessions and sets the new password.
	w = doAuthedJSON(t, h, "POST", "/api/auth/login", "", `{"username":"viewer","password":"viewer-pass-1234"}`)
	if w.Code != 200 {
		t.Fatalf("relogin viewer: %d %s", w.Code, w.Body.String())
	}
	viewerTok2 := decodeToken(t, w)
	if w := doAuthedJSON(t, h, "POST", fmt.Sprintf("/api/users/%d/reset-password", viewer.ID), admin1Tok,
		`{"new_password":"viewer-reset-9999"}`); w.Code != 200 {
		t.Fatalf("reset password: %d %s", w.Code, w.Body.String())
	}
	if s.sessionOK(viewerTok2) {
		t.Fatal("reset-password must immediately revoke target user's session")
	}
	if !s.sessionOK(admin1Tok) {
		t.Fatal("reset-password on viewer must not revoke admin1's session")
	}
	if w := doAuthedJSON(t, h, "POST", "/api/auth/login", "", `{"username":"viewer","password":"viewer-pass-1234"}`); w.Code != 401 {
		t.Fatalf("old password still accepted after reset: %d", w.Code)
	}
	w = doAuthedJSON(t, h, "POST", "/api/auth/login", "", `{"username":"viewer","password":"viewer-reset-9999"}`)
	if w.Code != 200 {
		t.Fatalf("new password login after reset: %d %s", w.Code, w.Body.String())
	}
	viewerTok3 := decodeToken(t, w)

	// Delete user revokes target user's sessions immediately; admin1 stays alive.
	if w := doAuthedJSON(t, h, "DELETE", fmt.Sprintf("/api/users/%d", viewer.ID), admin1Tok, ""); w.Code != 200 {
		t.Fatalf("delete viewer: %d %s", w.Code, w.Body.String())
	}
	if s.sessionOK(viewerTok3) {
		t.Fatal("deleted user's session must be revoked immediately")
	}
	if !s.sessionOK(admin1Tok) {
		t.Fatal("deleting viewer must not revoke admin1's session")
	}
	if w := doAuthedJSON(t, h, "DELETE", fmt.Sprintf("/api/users/%d", viewer.ID), admin1Tok, ""); w.Code != 404 {
		t.Fatalf("delete missing user: status=%d want 404", w.Code)
	}
}

func TestPerUserPasswordChangeRevocationIsolated(t *testing.T) {
	s, h := newUsersAPITestServer(t)

	s.setupMu.Lock()
	s.setupToken = "iso-setup"
	s.setupMu.Unlock()
	w := doAuthedJSON(t, h, "POST", "/api/auth/init", "",
		`{"username":"alice","password":"alice-password-1","setup_token":"iso-setup"}`)
	if w.Code != 200 {
		t.Fatalf("init alice: %d %s", w.Code, w.Body.String())
	}
	aliceTok := decodeToken(t, w)

	// Create user B (bob) and log both in.
	if w := doAuthedJSON(t, h, "POST", "/api/users", aliceTok,
		`{"username":"bob","password":"bob-password-123","role":"readonly"}`); w.Code != 201 {
		t.Fatalf("create bob: %d %s", w.Code, w.Body.String())
	}
	w = doAuthedJSON(t, h, "POST", "/api/auth/login", "", `{"username":"bob","password":"bob-password-123"}`)
	if w.Code != 200 {
		t.Fatalf("login bob: %d %s", w.Code, w.Body.String())
	}
	bobTok := decodeToken(t, w)

	// Prime the session cache for both users.
	if w := doAuthedJSON(t, h, "GET", "/api/auth/me", aliceTok, ""); w.Code != 200 {
		t.Fatalf("alice me before: %d", w.Code)
	}
	if w := doAuthedJSON(t, h, "GET", "/api/auth/me", bobTok, ""); w.Code != 200 {
		t.Fatalf("bob me before: %d", w.Code)
	}

	epochBefore := s.pwdVersion.Load()

	// Alice changes her own password: kills Alice's session, leaves global epoch
	// untouched, and leaves Bob's session alive.
	if w := doAuthedJSON(t, h, "POST", "/api/auth/change-password", aliceTok,
		`{"old_password":"alice-password-1","new_password":"alice-password-2"}`); w.Code != 200 {
		t.Fatalf("alice change-password: %d %s", w.Code, w.Body.String())
	}
	if s.pwdVersion.Load() != epochBefore {
		t.Fatalf("global pwdVersion moved from %d to %d on single-user password change", epochBefore, s.pwdVersion.Load())
	}
	if w := doAuthedJSON(t, h, "GET", "/api/auth/me", aliceTok, ""); w.Code != 401 {
		t.Fatalf("alice old token after change-password: status=%d want 401", w.Code)
	}
	if w := doAuthedJSON(t, h, "GET", "/api/auth/me", bobTok, ""); w.Code != 200 {
		t.Fatalf("bob token after alice change-password: status=%d want 200; body=%s", w.Code, w.Body.String())
	}

	// Bob (readonly) can change his own password too, killing only Bob's session.
	w = doAuthedJSON(t, h, "POST", "/api/auth/login", "", `{"username":"alice","password":"alice-password-2"}`)
	if w.Code != 200 {
		t.Fatalf("alice relogin: %d %s", w.Code, w.Body.String())
	}
	aliceTok2 := decodeToken(t, w)

	if w := doAuthedJSON(t, h, "POST", "/api/auth/change-password", bobTok,
		`{"old_password":"bob-password-123","new_password":"bob-password-456"}`); w.Code != 200 {
		t.Fatalf("bob change-password: %d %s", w.Code, w.Body.String())
	}
	if w := doAuthedJSON(t, h, "GET", "/api/auth/me", bobTok, ""); w.Code != 401 {
		t.Fatalf("bob old token after change-password: status=%d want 401", w.Code)
	}
	if w := doAuthedJSON(t, h, "GET", "/api/auth/me", aliceTok2, ""); w.Code != 200 {
		t.Fatalf("alice token after bob change-password: status=%d want 200", w.Code)
	}

	// approver(r) records the real username, not hardcoded ARTEX.
	var gotApprover string
	s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotApprover = s.approver(r)
		w.WriteHeader(204)
	})).ServeHTTP(httptest.NewRecorder(), requestWithToken("POST", "/api/tasks/1/x", aliceTok2))
	if gotApprover != "alice" {
		t.Fatalf("approver = %q, want alice", gotApprover)
	}
}
