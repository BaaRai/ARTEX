package server

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// cookieTestServer is a Server backed by the in-memory session store with
// ARTEX / correct-horse-1, so login and cookie auth run without PostgreSQL.
func cookieTestServer(t *testing.T) (*Server, *memSessions) {
	t.Helper()
	store := newMemSessions()
	store.addUser(t, artexUsername, "correct-horse-1")
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), loginLimit: newLoginLimiter(time.Now), sessions: store}
	return s, store
}

func postLogin(t *testing.T, s *Server, headers map[string]string, target string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("POST", target, strings.NewReader(`{"username":"ARTEX","password":"correct-horse-1"}`))
	r.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	s.login(w, r)
	return w
}

func findCookie(t *testing.T, w *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no %s cookie in %v", name, w.Header().Values("Set-Cookie"))
	return nil
}

func TestLoginSetsHttpOnlySessionCookie(t *testing.T) {
	s, _ := cookieTestServer(t)

	// Plain HTTP: no Secure attribute.
	w := postLogin(t, s, nil, "/api/auth/login")
	if w.Code != 200 {
		t.Fatalf("login: status=%d body=%s", w.Code, w.Body.String())
	}
	tok := tokenOf(t, w)
	c := findCookie(t, w, sessionCookieName)
	if !c.HttpOnly {
		t.Errorf("session cookie is not HttpOnly: %v", c)
	}
	if c.Value != tok {
		t.Errorf("session cookie value != JSON token")
	}
	if c.Path != "/" || c.SameSite != http.SameSiteLaxMode || c.MaxAge != int(jwtTTL.Seconds()) {
		t.Errorf("session cookie = %+v, want Path=/ SameSite=Lax MaxAge=%d", c, int(jwtTTL.Seconds()))
	}
	if c.Secure {
		t.Errorf("session cookie set Secure on a plain HTTP request")
	}
	// The credential-free marker the route guard reads rides along.
	m := findCookie(t, w, markerCookieName)
	if m.Value != "1" || m.HttpOnly {
		t.Errorf("marker cookie = %+v, want value 1 and not HttpOnly", m)
	}

	// HTTPS request: Secure is set.
	w = postLogin(t, s, nil, "https://example.com/api/auth/login")
	if w.Code != 200 || !findCookie(t, w, sessionCookieName).Secure {
		t.Errorf("HTTPS login: status=%d Secure not set (%v)", w.Code, w.Header().Values("Set-Cookie"))
	}
	// X-Forwarded-Proto=https behind a TRUSTED proxy: Secure is set.
	// (httptest's peer 192.0.2.1 must be a configured trusted proxy;
	// untrusted XFP is ignored — see TestXFPUntrustedPeerNoSecure.)
	s.trustedProxies = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	w = postLogin(t, s, map[string]string{"X-Forwarded-Proto": "https"}, "/api/auth/login")
	if w.Code != 200 || !findCookie(t, w, sessionCookieName).Secure {
		t.Errorf("X-Forwarded-Proto login: status=%d Secure not set (%v)", w.Code, w.Header().Values("Set-Cookie"))
	}
	// Untrusted peer: XFP is ignored, Secure stays off.
	s.trustedProxies = nil
	w = postLogin(t, s, map[string]string{"X-Forwarded-Proto": "https"}, "/api/auth/login")
	if w.Code != 200 || findCookie(t, w, sessionCookieName).Secure {
		t.Errorf("untrusted XFP login: status=%d Secure set (%v)", w.Code, w.Header().Values("Set-Cookie"))
	}
}

func withSessionCookie(r *http.Request, tok string) *http.Request {
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: tok})
	return r
}

func TestCookieAuthWithCSRFHeader(t *testing.T) {
	s, _ := cookieTestServer(t)
	tok := tokenOf(t, loginAs(s, artexUsername, "correct-horse-1"))

	reached := false
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusNoContent)
	}))
	serve := func(r *http.Request) int {
		reached = false
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}

	// Safe methods ride the cookie alone.
	if got := serve(withSessionCookie(httptest.NewRequest("GET", "/api/tasks", nil), tok)); got != 204 || !reached {
		t.Errorf("cookie GET: status=%d reached=%v, want 204", got, reached)
	}
	if got := serve(withSessionCookie(httptest.NewRequest("HEAD", "/api/tasks", nil), tok)); got != 204 {
		t.Errorf("cookie HEAD: status=%d, want 204", got)
	}
	// Mutations need the CSRF header the web client sends.
	r := withSessionCookie(httptest.NewRequest("POST", "/api/tasks", nil), tok)
	if got := serve(r); got != 403 || reached {
		t.Errorf("cookie POST without CSRF header: status=%d reached=%v, want 403", got, reached)
	}
	r = withSessionCookie(httptest.NewRequest("POST", "/api/tasks", nil), tok)
	r.Header.Set("Origin", "https://evil.example")
	if got := serve(r); got != 403 {
		t.Errorf("cookie POST cross-origin without header: status=%d, want 403", got)
	}
	r = withSessionCookie(httptest.NewRequest("POST", "/api/tasks", nil), tok)
	r.Header.Set(csrfHeaderName, csrfHeaderValue)
	if got := serve(r); got != 204 || !reached {
		t.Errorf("cookie POST with CSRF header: status=%d reached=%v, want 204", got, reached)
	}
	r = withSessionCookie(httptest.NewRequest("DELETE", "/api/tasks/1", nil), tok)
	r.Header.Set(csrfHeaderName, "nope")
	if got := serve(r); got != 403 {
		t.Errorf("cookie DELETE with wrong CSRF header: status=%d, want 403", got)
	}
	// Bearer needs no CSRF header and wins over the cookie.
	r = withSessionCookie(httptest.NewRequest("POST", "/api/tasks", nil), tok)
	r.Header.Set("Authorization", "Bearer "+tok)
	if got := serve(r); got != 204 {
		t.Errorf("bearer POST: status=%d, want 204", got)
	}
	// A bad bearer never falls back to a good cookie.
	r = withSessionCookie(httptest.NewRequest("POST", "/api/tasks", nil), tok)
	r.Header.Set("Authorization", "Bearer nope")
	r.Header.Set(csrfHeaderName, csrfHeaderValue)
	if got := serve(r); got != 401 {
		t.Errorf("bad bearer + good cookie: status=%d, want 401", got)
	}
	// The marker cookie alone is not a session.
	r = httptest.NewRequest("GET", "/api/tasks", nil)
	r.AddCookie(&http.Cookie{Name: markerCookieName, Value: "1"})
	if got := serve(r); got != 401 {
		t.Errorf("marker cookie only: status=%d, want 401", got)
	}
	// extractToken: cookie used without Bearer, Bearer wins when present.
	if got := extractToken(withSessionCookie(httptest.NewRequest("GET", "/api/tasks", nil), tok)); got != tok {
		t.Errorf("extractToken(cookie) = %q, want the cookie token", got)
	}
	r = withSessionCookie(httptest.NewRequest("GET", "/api/tasks", nil), tok)
	r.Header.Set("Authorization", "Bearer nope")
	if got := extractToken(r); got != "nope" {
		t.Errorf("extractToken(bearer+cookie) = %q, want the bearer value", got)
	}
}

func TestLogoutViaCookieClearsCookieAndRevokes(t *testing.T) {
	s, _ := cookieTestServer(t)
	tok := tokenOf(t, loginAs(s, artexUsername, "correct-horse-1"))

	// Cookie logout without the CSRF header is refused and the session lives.
	r := withSessionCookie(httptest.NewRequest("POST", "/api/auth/logout", nil), tok)
	w := httptest.NewRecorder()
	s.authLogout(w, r)
	if w.Code != 403 {
		t.Fatalf("logout without CSRF header: status=%d, want 403", w.Code)
	}
	if !s.sessionOK(tok) {
		t.Fatal("the refused logout revoked the session")
	}

	// With the header it revokes, answers 204, and expires both cookies.
	r = withSessionCookie(httptest.NewRequest("POST", "/api/auth/logout", nil), tok)
	r.Header.Set(csrfHeaderName, csrfHeaderValue)
	w = httptest.NewRecorder()
	s.authLogout(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("logout: status=%d body=%s, want 204", w.Code, w.Body.String())
	}
	setCookies := strings.Join(w.Header().Values("Set-Cookie"), "\n")
	for _, name := range []string{sessionCookieName, markerCookieName} {
		found := false
		for _, line := range w.Header().Values("Set-Cookie") {
			if strings.HasPrefix(line, name+"=") && strings.Contains(line, "Max-Age=0") {
				found = true
			}
		}
		if !found {
			t.Errorf("logout did not expire %s; Set-Cookie: %s", name, setCookies)
		}
	}
	if s.sessionOK(tok) {
		t.Error("session still accepted after logout")
	}
	// And the dead credential is refused through requireAuth either way.
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, withSessionCookie(httptest.NewRequest("GET", "/api/tasks", nil), tok))
	if w.Code != 401 {
		t.Errorf("cookie request after logout: status=%d, want 401", w.Code)
	}
}

func TestLoginWithSessionCookieRequiresCSRFHeader(t *testing.T) {
	s, _ := cookieTestServer(t)
	tok := tokenOf(t, loginAs(s, artexUsername, "correct-horse-1"))

	// A browser login riding a stale session cookie needs the CSRF header…
	r := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"ARTEX","password":"correct-horse-1"}`))
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: tok})
	w := httptest.NewRecorder()
	s.login(w, r)
	if w.Code != 403 {
		t.Errorf("login with stale cookie, no header: status=%d, want 403", w.Code)
	}
	// …which the web client always sends.
	r = httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"ARTEX","password":"correct-horse-1"}`))
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: tok})
	r.Header.Set(csrfHeaderName, csrfHeaderValue)
	w = httptest.NewRecorder()
	s.login(w, r)
	if w.Code != 200 {
		t.Errorf("login with stale cookie + header: status=%d, want 200", w.Code)
	}
	// A cookie-less API login is unaffected.
	if w := loginAs(s, artexUsername, "correct-horse-1"); w.Code != 200 {
		t.Errorf("cookie-less login: status=%d, want 200", w.Code)
	}
}

func TestLegacyTokenAcceptIsCounted(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	before := LegacyTokenAccepts()
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, withSessionCookie(httptest.NewRequest("GET", "/api/tasks", nil), tok))
	if w.Code != 204 {
		t.Fatalf("legacy token via cookie: status=%d, want 204", w.Code)
	}
	if after := LegacyTokenAccepts(); after <= before {
		t.Errorf("LegacyTokenAccepts = %d, want > %d after a legacy accept", after, before)
	}
}
