package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestDeviceSessions(t *testing.T) {
	f := pgPrincipalFixture(t)
	s := f.s
	h := s.Handler()
	call := func(method, path, token string, status int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, requestWithToken(method, path, token))
		if w.Code != status {
			t.Fatalf("%s %s: status %d, want %d", method, path, w.Code, status)
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s %s: missing no-store", method, path)
		}
		return w
	}
	issue := func(user *db.User, device string) string {
		t.Helper()
		r := httptest.NewRequest("POST", "/api/auth/login", nil)
		r.Header.Set("User-Agent", device)
		tok, err := s.issueSession(r, user, s.pwdVersion.Load())
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	const path = "/api/me/sessions"
	phone := issue(f.alice, "Phone")
	tablet := issue(f.alice, "Tablet")
	other := issue(f.artex, "Other user")
	oldID := tokenJTI(t, s, issue(f.alice, "Expired"))
	gone := issue(f.alice, "Signed out")
	if logoutStatus(s, gone) != 204 {
		t.Fatal("logout failed")
	}
	call("GET", path, "", 401)
	call("DELETE", path+"/"+strings.Repeat("a", 64), "", 401)
	type page struct {
		Items []struct {
			Ref     string    `json:"ref"`
			Current bool      `json:"current"`
			Agent   string    `json:"user_agent"`
			Created time.Time `json:"created_at"`
			Seen    time.Time `json:"last_seen_at"`
			Expires time.Time `json:"expires_at"`
		} `json:"items"`
	}
	// Login prunes expired rows, so expire this session after the last login.
	f.expireRow(t, oldID)
	var expired bool
	err := s.m.pg.QueryRow(`SELECT expires_at <= now() AND revoked_at IS NULL
		FROM user_sessions WHERE id=$1`, oldID).Scan(&expired)
	if err != nil || !expired {
		t.Fatalf("expected an expired session in the table before listing: %v", err)
	}
	w := call("GET", path+"?user_id=1", phone, 200)
	var p page
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || len(p.Items) != 2 {
		t.Fatalf("expected only the two active sessions: count %d, err %v", len(p.Items), err)
	}
	for _, secret := range []string{phone, tablet, tokenJTI(t, s, phone), tokenJTI(t, s, tablet), "client_ip", "user_id", "session_id", "Other user", "Expired", "Signed out"} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("list included private or inactive fields")
		}
	}
	validRef := regexp.MustCompile("^[0-9a-f]{64}$")
	refs := map[string]string{}
	for _, d := range p.Items {
		if !validRef.MatchString(d.Ref) || d.Current != (d.Agent == "Phone") || d.Created.IsZero() || d.Seen.Before(d.Created) || !d.Expires.After(d.Created) {
			t.Fatal("incorrect session metadata")
		}
		refs[d.Agent] = d.Ref
	}
	if refs["Phone"] == "" || refs["Tablet"] == "" || refs["Tablet"] == refs["Phone"] {
		t.Fatal("missing or duplicate references")
	}
	call("GET", path+"?after=bad", phone, 400)
	call("GET", path+"?after="+refs["Phone"]+"&after="+refs["Tablet"], phone, 400)
	call("DELETE", path+"/bad", phone, 400)
	// A failed store read must leave the target signed in.
	s.sessCache.revokedAll()
	restore := f.breakStore(t)
	call("DELETE", path+"/"+refs["Tablet"], phone, 503)
	restore()
	// Cancel after authentication so the device queries themselves fail.
	for _, method := range []string{"GET", "DELETE"} {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		r := httptest.NewRequestWithContext(ctx, method, path, nil)
		r.SetPathValue("ref", refs["Tablet"])
		p := Principal{Method: AuthPassword, UserID: f.alice.ID, SessionID: tokenJTI(t, s, phone)}
		w := httptest.NewRecorder()
		s.deviceSessions(w, withPrincipal(r, p))
		if w.Code != 503 {
			t.Fatalf("cancelled %s status %d, want 503", method, w.Code)
		}
	}
	call("DELETE", path+"/"+refs["Tablet"], other, 404)
	call("DELETE", path+"/"+refs["Phone"], phone, 404)
	t.Run("cancel while waiting for the target row", func(t *testing.T) {
		pg := s.m.pg
		id := tokenJTI(t, s, tablet)
		tx, err := pg.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := tx.Exec("SELECT id FROM user_sessions WHERE id=$1 FOR UPDATE", id); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan int, 1)
		go func() {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, requestWithToken("DELETE", path+"/"+refs["Tablet"], phone).WithContext(ctx))
			done <- w.Code
		}()
		waitForPGLockWaiter(t, pg, "%UPDATE user_sessions s SET revoked_at%")
		cancel()
		if status := <-done; status != 503 {
			t.Fatalf("cancelled DELETE status %d, want 503", status)
		}
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		// Wait behind any still-pending update, bypassing the session cache.
		var active bool
		if err := pg.QueryRow("SELECT revoked_at IS NULL FROM user_sessions WHERE id=$1 FOR UPDATE", id).Scan(&active); err != nil || !active {
			t.Fatalf("cancelled sign-out changed the target session: %v", err)
		}
	})
	// A protected request primes the session cache before the remote sign-out.
	if getMe(s, "Bearer "+tablet).Code != 200 {
		t.Fatal("tablet should still be signed in")
	}
	// Two simultaneous requests to revoke the same login must change it once.
	results := make(chan int, 2)
	for range 2 {
		go func() {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, requestWithToken("DELETE", path+"/"+refs["Tablet"], phone))
			results <- w.Code
		}()
	}
	a, b := <-results, <-results
	if min(a, b) != 204 || max(a, b) != 404 {
		t.Fatalf("concurrent revocation statuses %d and %d", a, b)
	}
	if getMe(s, "Bearer "+tablet).Code != 401 {
		t.Fatal("revocation left a cached session active")
	}
	call("DELETE", path+"/"+refs["Tablet"], phone, 404)
	if w := call("GET", path, phone, 200); strings.Contains(w.Body.String(), "Tablet") || !strings.Contains(w.Body.String(), "Phone") {
		t.Fatal("wrong session removed")
	}
	if getMe(s, "Bearer "+other).Code != 200 {
		t.Fatal("another user's session was affected")
	}
}

func TestDeviceSessionsLegacy(t *testing.T) {
	f := memPrincipalFixture(t)
	legacy, err := signJWTVersion(f.s.jwtKey, f.s.pwdVersion.Load())
	if err != nil {
		t.Fatal(err)
	}
	if getMe(f.s, "Bearer "+legacy).Code != 200 {
		t.Fatal("fixture requires a valid legacy login")
	}
	for method, path := range map[string]string{"GET": "/api/me/sessions", "DELETE": "/api/me/sessions/" + strings.Repeat("a", 64)} {
		w := httptest.NewRecorder()
		f.s.Handler().ServeHTTP(w, requestWithToken(method, path, legacy))
		if w.Code != 403 {
			t.Fatalf("legacy %s status %d, want 403", method, w.Code)
		}
	}
}

func TestDeviceSessionsPagination(t *testing.T) {
	f := pgPrincipalFixture(t)
	s := f.s
	token, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), f.alice, s.pwdVersion.Load())
	if err != nil {
		t.Fatal(err)
	}
	pg := s.m.pg
	if _, err := pg.Exec(`INSERT INTO user_sessions(id,user_id,expires_at)
        SELECT 'sample-' || $1::bigint || '-' || i, $1, now()+interval '1 hour'
        FROM generate_series(1,101) i`, f.alice.ID); err != nil {
		t.Fatal(err)
	}
	type page struct {
		Items []struct {
			Ref     string `json:"ref"`
			Current bool   `json:"current"`
		} `json:"items"`
		Next string `json:"next"`
	}
	h := s.Handler()
	read := func(query string) page {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, requestWithToken("GET", "/api/me/sessions"+query, token))
		var p page
		if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || w.Code != 200 {
			t.Fatalf("status %d, error %v", w.Code, err)
		}
		return p
	}
	first := read("")
	if len(first.Items) != 100 || first.Next == "" || first.Next != first.Items[99].Ref {
		t.Fatal("wrong first page or cursor")
	}
	victim := first.Items[0]
	if victim.Current {
		victim = first.Items[1]
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, requestWithToken("DELETE", "/api/me/sessions/"+victim.Ref, token))
	if w.Code != 204 {
		t.Fatalf("revocation status %d", w.Code)
	}
	last := read("?after=" + first.Next)
	if len(last.Items) != 2 || last.Next != "" {
		t.Fatal("sign-out changed the next page")
	}
	if end := read("?after=" + last.Items[1].Ref); len(end.Items) != 0 || end.Next != "" {
		t.Fatal("expected an empty page after the last device")
	}
	seen := map[string]bool{}
	for _, p := range []page{first, last} {
		for _, item := range p.Items {
			if seen[item.Ref] {
				t.Fatal("repeated session across pages")
			}
			seen[item.Ref] = true
		}
	}

	// Bypass this process's cache invalidation to simulate another replica.
	current := tokenJTI(t, s, token)
	if ok, err := pg.RevokeSession(current); err != nil || !ok {
		t.Fatalf("external sign-out: %v", err)
	}
	if items, err := pg.DeviceSessions(t.Context(), f.alice.ID, current, "", 100); err != nil || len(items) != 0 {
		t.Fatalf("inactive caller saw %d devices, error %v", len(items), err)
	}
	target := last.Items[0]
	if target.Current {
		target = last.Items[1]
	}
	if id, err := pg.RevokeOtherSession(t.Context(), f.alice.ID, current, target.Ref); err != nil || id != "" {
		t.Fatalf("inactive caller could change devices, error %v", err)
	}
}

func TestDeviceSessionsRemoteLogout(t *testing.T) {
	f := pgPrincipalFixture(t)
	s := f.s
	h := s.Handler()
	for method, path := range map[string]string{"GET": "/api/me/sessions", "DELETE": "/api/me/sessions/" + strings.Repeat("a", 64)} {
		t.Run(method, func(t *testing.T) {
			token, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), f.alice, s.pwdVersion.Load())
			if err != nil {
				t.Fatal(err)
			}
			if getMe(s, "Bearer "+token).Code != 200 {
				t.Fatal("could not prime the login cache")
			}
			if ok, err := s.m.pg.RevokeSession(tokenJTI(t, s, token)); err != nil || !ok {
				t.Fatalf("external sign-out: %v", err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, requestWithToken(method, path, token))
			if w.Code != 401 {
				t.Fatalf("status after remote logout = %d, want 401", w.Code)
			}
			if getMe(s, "Bearer "+token).Code != 401 {
				t.Fatal("inactive caller remained cached")
			}
		})
	}
}
