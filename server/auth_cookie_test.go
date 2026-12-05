package server

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// cookieAttrs folds the Set-Cookie header's semicolon-separated attributes into
// a lowercase-keyed map for assertions.
func cookieAttrs(t *testing.T, w *httptest.ResponseRecorder) map[string]string {
	t.Helper()
	sc := w.Header().Get("Set-Cookie")
	if sc == "" {
		t.Fatal("expected a Set-Cookie header, got none")
	}
	parts := strings.Split(sc, ";")
	out := map[string]string{}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if k, v, ok := strings.Cut(p, "="); ok {
			out[strings.ToLower(k)] = v
		} else {
			out[strings.ToLower(p)] = "present"
		}
	}
	return out
}

// TestAuthCookieSetsHttpOnly pins the F-1 fix: the session cookie must carry
// HttpOnly and SameSite=Lax, and its value must be the token the client
// submitted. Secure is conditional on the request scheme (see
// TestSessionCookieSecure), asserted separately.
func TestAuthCookieSetsHttpOnly(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("signJWT: %v", err)
	}

	body, _ := json.Marshal(map[string]string{"token": tok})
	req := httptest.NewRequest(http.MethodPost, "/api/auth/cookie", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.authCookie(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	a := cookieAttrs(t, w)
	if a["httponly"] != "present" {
		t.Errorf("Set-Cookie must be HttpOnly, got: %v", a)
	}
	if !strings.EqualFold(a["samesite"], "Lax") {
		t.Errorf("Set-Cookie SameSite = %q, want Lax", a["samesite"])
	}
	if a[artexTokenCookie] != tok {
		t.Errorf("cookie value = %q, want the submitted token", a[artexTokenCookie])
	}
}

// TestSessionCookieSecure pins the Secure-attribute logic: Secure is set on
// https (direct TLS or X-Forwarded-Proto) and OMITTED on plain http, so the
// default :8787 local deploy keeps working instead of silently dropping the
// cookie.
func TestSessionCookieSecure(t *testing.T) {
	cases := []struct {
		name    string
		tls     bool
		xff     string
		wantSec bool
	}{
		{"plain http", false, "", false},
		{"direct tls", true, "", true},
		{"proxy https", false, "https", true},
		{"proxy http", false, "http", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/auth/cookie", nil)
			if c.tls {
				req.TLS = &tls.ConnectionState{}
			}
			if c.xff != "" {
				req.Header.Set("X-Forwarded-Proto", c.xff)
			}
			if got := sessionCookieSecure(req); got != c.wantSec {
				t.Errorf("sessionCookieSecure() = %v, want %v", got, c.wantSec)
			}
		})
	}
}

// TestLoginSetsHttpOnlyCookie is the regression guard for the login race: the
// login response itself must set the session cookie (same response that returns
// the token), so the SPA does not depend on a second request that could be
// cancelled by the post-login redirect.
func TestLoginSetsHttpOnlyCookie(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), loginLimit: newLoginLimiter(time.Now)}
	// login() is exercised with a fake getSetting so no PostgreSQL is needed.
	body := `{"username":"ARTEX","password":"correct"}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.login(w, r, func(string) (string, bool, error) {
			hash, err := bcrypt.GenerateFromPassword([]byte("correct"), bcrypt.DefaultCost)
			if err != nil {
				return "", false, err
			}
			return string(hash), true, nil
		})
	}))
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	sc := resp.Header.Get("Set-Cookie")
	if sc == "" {
		t.Fatal("login must set the session cookie")
	}
	if !strings.Contains(sc, "HttpOnly") {
		t.Errorf("login Set-Cookie must be HttpOnly, got: %s", sc)
	}
}

// TestAuthCookieRejectsBadToken ensures the endpoint cannot be used to stash an
// arbitrary or foreign token as a cookie — only one that verifies under this
// server's key.
func TestAuthCookieRejectsBadToken(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	for name, body := range map[string]string{
		"empty":     `{"token":""}`,
		"garbage":   `{"token":"not-a-jwt"}`,
		"no-field":  `{}`,
		"bad-json":  `not json at all`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/cookie", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.authCookie(w, req)
		if w.Code == http.StatusOK {
			t.Errorf("%s: status = 200, want 4xx", name)
		}
		if len(w.Header().Values("Set-Cookie")) != 0 {
			t.Errorf("%s: must not set a cookie on failure", name)
		}
	}
}

// TestAuthLogoutClearsCookie checks the logout path clears the HttpOnly cookie
// (Max-Age<0) with the same protective attributes.
func TestAuthLogoutClearsCookie(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	w := httptest.NewRecorder()
	s.authLogout(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	a := cookieAttrs(t, w)
	if a["httponly"] != "present" {
		t.Errorf("clearing cookie must stay HttpOnly, got: %v", a)
	}
	// Go normalizes MaxAge<0 to "Max-Age=0", which tells the browser to drop
	// the cookie immediately (both mean "expire now").
	if a["max-age"] != "0" {
		t.Errorf("Max-Age = %q, want 0 to expire the cookie", a["max-age"])
	}
}
