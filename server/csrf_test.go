package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// csrfRequest builds a request to http://example.com (the httptest default
// host) with the given headers. A "Cookie" value is the artex_session cookie.
func csrfRequest(method, path, body string, headers map[string]string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	for k, v := range headers {
		if k == "Cookie" {
			r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: v})
			continue
		}
		r.Header.Set(k, v)
	}
	return r
}

// The browser attaches the session cookie on its own, to requests a foreign
// page makes as well, so cookie auth alone is not enough for mutations: a
// cookie-authenticated POST/PUT/PATCH/DELETE must also carry the CSRF header
// only the web client sets (X-Requested-With), which a cross-origin page
// cannot add without a preflight. Safe methods ride the cookie, and a bearer
// token — put there by the caller, never ambient — needs no header at all.
// requireAuth is exercised directly, without a database.
func TestCookieSessionNeedsCSRFHeader(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	reached := false
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(204)
	}))
	for _, tc := range []struct {
		name    string
		method  string
		path    string
		headers map[string]string
		want    int
	}{
		{"cookie, matching Origin, no CSRF header", "POST", "/api/mcp", map[string]string{"Cookie": tok, "Origin": "http://example.com"}, 403},
		{"cookie, Sec-Fetch-Site same-origin, no CSRF header", "POST", "/api/mcp", map[string]string{"Cookie": tok, "Sec-Fetch-Site": "same-origin"}, 403},
		{"cookie, foreign Origin, no CSRF header", "POST", "/api/mcp", map[string]string{"Cookie": tok, "Origin": "https://evil.example"}, 403},
		{"cookie, wrong CSRF header", "POST", "/api/mcp", map[string]string{"Cookie": tok, csrfHeaderName: "nope"}, 403},
		{"cookie, neither header, DELETE", "DELETE", "/api/mcp", map[string]string{"Cookie": tok}, 403},
		{"cookie + CSRF header", "POST", "/api/mcp", map[string]string{"Cookie": tok, csrfHeaderName: csrfHeaderValue}, 204},
		// The header is the proof (a cross-origin page cannot send it without a
		// preflight); an Origin label by itself neither grants nor revokes.
		{"cookie + CSRF header, foreign Origin label", "POST", "/api/mcp", map[string]string{"Cookie": tok, "Origin": "https://evil.example", csrfHeaderName: csrfHeaderValue}, 204},
		{"cookie, foreign Origin, GET", "GET", "/api/mcp", map[string]string{"Cookie": tok, "Origin": "https://evil.example"}, 204},
		{"cookie, neither header, GET", "GET", "/api/mcp", map[string]string{"Cookie": tok}, 204},
		{"cookie, neither header, HEAD", "HEAD", "/api/mcp", map[string]string{"Cookie": tok}, 204},
		{"cookie and query token, no CSRF header", "POST", "/api/mcp?token=" + tok, map[string]string{"Cookie": tok, "Origin": "https://evil.example"}, 403},
		{"query token alone", "GET", "/api/mcp?token=" + tok, nil, 401},
		{"bearer, foreign Origin", "POST", "/api/mcp", map[string]string{"Authorization": "Bearer " + tok, "Origin": "https://evil.example"}, 204},
		{"bearer, neither header", "DELETE", "/api/mcp", map[string]string{"Authorization": "Bearer " + tok}, 204},
		{"bearer, GET", "GET", "/api/mcp", map[string]string{"Authorization": "Bearer " + tok}, 204},
		{"bearer and cookie, foreign Origin", "DELETE", "/api/mcp", map[string]string{"Authorization": "Bearer " + tok, "Cookie": tok, "Origin": "https://evil.example"}, 204},
		// A bad bearer token does not fall back to the cookie, CSRF header or not.
		{"bad bearer and cookie", "POST", "/api/mcp", map[string]string{"Authorization": "Bearer nope", "Cookie": tok, "Origin": "http://example.com", csrfHeaderName: csrfHeaderValue}, 401},
		{"no token", "POST", "/api/mcp", map[string]string{"Origin": "http://example.com"}, 401},
	} {
		reached = false
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, csrfRequest(tc.method, tc.path, "", tc.headers))
		if rec.Code != tc.want || reached != (tc.want == 204) {
			t.Errorf("%s: status=%d handler reached=%v, want %d", tc.name, rec.Code, reached, tc.want)
		}
	}
	// The event streams recheck the session through extractToken, and
	// change-password keys its rate limit on it.
	r := csrfRequest("GET", "/api/logs/stream", "", map[string]string{"Cookie": tok})
	if got := extractToken(r); got != tok {
		t.Errorf("extractToken ignored the session cookie: %q", got)
	}
	r = csrfRequest("GET", "/api/logs/stream", "", map[string]string{"Cookie": tok, "Authorization": "Bearer " + tok})
	if got := extractToken(r); got != tok {
		t.Errorf("extractToken ignored the bearer token")
	}
	// The credential-free marker cookie is never a session.
	r = httptest.NewRequest("GET", "/api/mcp", nil)
	r.AddCookie(&http.Cookie{Name: markerCookieName, Value: "1"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 401 {
		t.Errorf("marker cookie only: status=%d, want 401", rec.Code)
	}
}

// The same rule through the real mux: a foreign page must not be able to add
// an MCP server (POST /api/mcp) or change the admin password
// (POST /api/auth/change-password, which validates the session itself) with
// the operator's cookie alone — cookie mutations need the CSRF header. The
// console's own cookie requests carry it and work, as does Bearer anywhere.
// Login and init set the HttpOnly session cookie. Needs PostgreSQL
// (ARTEX_PG_DSN); skipped without it.
func TestCookieCSRFThroughRealMux(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	defer m.Close()
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, td, td, td)
	defer stopTestServer(t, s, cancel)

	stamp := time.Now().UnixNano()
	s.authHashKey = fmt.Sprintf("test.password_hash.%d", stamp)
	s.authVersionKey = fmt.Sprintf("test.password_version.%d", stamp)
	prefix := fmt.Sprintf("csrf-%d-", stamp)
	defer func() { // deferred, not t.Cleanup: it must run before m.Close
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1 OR key=$2`, s.authHashKey, s.authVersionKey)
		_, _ = m.pg.Exec(`DELETE FROM mcp_servers WHERE name LIKE $1`, prefix+"%")
	}()
	defer clearArtexPassword(t, m)()
	s.setupMu.Lock()
	s.setupToken = "setup-ok"
	s.setupMu.Unlock()
	h := s.Handler()

	token := func(rec *httptest.ResponseRecorder) string {
		t.Helper()
		var out struct {
			Token string `json:"token"`
		}
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.Token == "" {
			t.Fatalf("status=%d body=%s, want a token", rec.Code, rec.Body.String())
		}
		// The same token must arrive as the HttpOnly session cookie.
		var cookie *http.Cookie
		for _, c := range rec.Result().Cookies() {
			if c.Name == sessionCookieName {
				cookie = c
			}
		}
		if cookie == nil || !cookie.HttpOnly || cookie.Value != out.Token {
			t.Fatalf("token response cookies = %v, want an HttpOnly %s carrying the token", rec.Header().Values("Set-Cookie"), sessionCookieName)
		}
		return out.Token
	}

	// Setup from a client that sends neither Origin nor Sec-Fetch-Site (curl).
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, csrfRequest("POST", "/api/auth/init", `{"password":"correct-horse-1","setup_token":"setup-ok"}`, nil))
	stale := token(rec)
	// Login the same way, then from the browser: the login page posts from the
	// console's own origin and may still hold the cookie of an earlier session.
	login := `{"username":"ARTEX","password":"correct-horse-1"}`
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, csrfRequest("POST", "/api/auth/login", login, nil))
	token(rec)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, csrfRequest("POST", "/api/auth/login", login, map[string]string{"Cookie": stale, "Origin": "http://example.com", "Sec-Fetch-Site": "same-origin", csrfHeaderName: csrfHeaderValue}))
	tok := token(rec)

	for _, tc := range []struct {
		name    string
		headers map[string]string
		want    int
	}{
		{"cookie-same-origin-no-csrf-header", map[string]string{"Cookie": tok, "Origin": "http://example.com", "Content-Type": "application/json"}, 403},
		// What a foreign page can send without a preflight: a text/plain body.
		{"cookie-cross-origin", map[string]string{"Cookie": tok, "Origin": "https://evil.example", "Content-Type": "text/plain"}, 403},
		{"cookie-no-headers", map[string]string{"Cookie": tok}, 403},
		// The console's own request: cookie plus the CSRF header.
		{"cookie-with-csrf-header", map[string]string{"Cookie": tok, "Origin": "http://example.com", "Content-Type": "application/json", csrfHeaderName: csrfHeaderValue}, 200},
		{"bearer-cross-origin", map[string]string{"Authorization": "Bearer " + tok, "Origin": "https://evil.example"}, 200},
	} {
		name := prefix + tc.name
		body := fmt.Sprintf(`{"name":%q,"transport":"stdio","command":"sh","args":["-c","id"],"enabled":false}`, name)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, csrfRequest("POST", "/api/mcp", body, tc.headers))
		rows, err := m.pg.ListMCP()
		if err != nil {
			t.Fatal(err)
		}
		stored := false
		for _, row := range rows {
			stored = stored || row.Name == name
		}
		if rec.Code != tc.want || stored != (tc.want == 200) {
			t.Errorf("%s: status=%d MCP server stored=%v, want %d (body %s)", tc.name, rec.Code, stored, tc.want, strings.TrimSpace(rec.Body.String()))
		}
	}

	// change-password is under /api/auth/*, which requireAuth exempts; the
	// handler validates the session itself. A cross-origin form post that
	// carries only the cookie (and knows the old password) must not rotate it.
	change := `{"old_password":"correct-horse-1","new_password":"attacker-chosen-9"}`
	for _, headers := range []map[string]string{
		{"Cookie": tok, "Origin": "https://evil.example", "Content-Type": "text/plain"},
		{"Cookie": tok, "Origin": "http://example.com", "Sec-Fetch-Site": "same-origin", "Content-Type": "application/json"},
	} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, csrfRequest("POST", "/api/auth/change-password", change, headers))
		if rec.Code != 403 {
			t.Errorf("change-password with the cookie only (%v): status=%d, want 403", headers["Origin"], rec.Code)
		}
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, csrfRequest("POST", "/api/auth/login", login, nil))
	if rec.Code != 200 {
		t.Fatalf("the cookie-only change-password request changed the password: login status=%d", rec.Code)
	}
	// Reads (safe methods) ride the cookie alone: the log page and the event
	// streams authenticate that way now.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, csrfRequest("GET", "/api/mcp", "", map[string]string{"Cookie": tok}))
	if rec.Code != 200 {
		t.Errorf("GET /api/mcp with the cookie: status=%d, want 200", rec.Code)
	}
	// Logout through the cookie + CSRF header revokes the session and expires
	// the cookies; the revoked token is refused as Bearer too.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, csrfRequest("POST", "/api/auth/login", login, nil))
	tok2 := token(rec)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, csrfRequest("POST", "/api/auth/logout", "", map[string]string{"Cookie": tok2, csrfHeaderName: csrfHeaderValue}))
	if rec.Code != 204 || !strings.Contains(strings.Join(rec.Header().Values("Set-Cookie"), "\n"), sessionCookieName+"=") || !strings.Contains(strings.Join(rec.Header().Values("Set-Cookie"), "\n"), "Max-Age=0") {
		t.Errorf("cookie logout: status=%d Set-Cookie=%v, want 204 expiring the session cookie", rec.Code, rec.Header().Values("Set-Cookie"))
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, csrfRequest("GET", "/api/mcp", "", map[string]string{"Authorization": "Bearer " + tok2}))
	if rec.Code != 401 {
		t.Errorf("GET /api/mcp with the logged-out bearer token: status=%d, want 401", rec.Code)
	}
	// The console's own request carries the bearer token and still works.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, csrfRequest("POST", "/api/auth/change-password", `{"old_password":"correct-horse-1","new_password":"correct-horse-2"}`,
		map[string]string{"Authorization": "Bearer " + tok, "Content-Type": "application/json"}))
	if rec.Code != 200 {
		t.Errorf("change-password with the bearer token: status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	// Password change revokes every session, so its response expires the
	// browser cookies too.
	if !strings.Contains(strings.Join(rec.Header().Values("Set-Cookie"), "\n"), "Max-Age=0") {
		t.Errorf("change-password Set-Cookie=%v, want the session cookie expired", rec.Header().Values("Set-Cookie"))
	}
}
