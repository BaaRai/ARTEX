package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
)

// captureSlog makes the default slog logger a text handler writing to a
// buffer for the test and puts the previous one back afterwards.
func captureSlog(t *testing.T) *lockedBuffer {
	t.Helper()
	buf := &lockedBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return buf
}

// logLineWith returns the one captured line that contains every part, and
// fails the test unless exactly one line does.
func logLineWith(t *testing.T, buf *lockedBuffer, parts ...string) string {
	t.Helper()
	var found []string
	for line := range strings.SplitSeq(buf.String(), "\n") {
		ok := line != ""
		for _, p := range parts {
			ok = ok && strings.Contains(line, p)
		}
		if ok {
			found = append(found, line)
		}
	}
	if len(found) != 1 {
		t.Fatalf("want exactly one log line with %q, got %d:\n%s", parts, len(found), buf.String())
	}
	return found[0]
}

func sessionTag(jti string) string {
	sum := sha256.Sum256([]byte(jti))
	return hex.EncodeToString(sum[:])[:12]
}

func TestActorAttrsNamesPrincipalWithoutRawSession(t *testing.T) {
	const jti = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"
	r := withPrincipal(httptest.NewRequest("POST", "/api/x", nil), Principal{
		UserID: 7, Username: "alice", SessionID: jti, Method: AuthPassword,
	})
	got := actorAttrs(r, nil)
	want := []any{
		"actor", "user",
		"actor_user_id", int64(7),
		"actor_username", "alice",
		"actor_session", sessionTag(jti),
		"actor_method", "password",
		"actor_ip", "192.0.2.1",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("actorAttrs = %#v, want %#v", got, want)
	}
	if strings.Contains(fmt.Sprint(got...), jti) {
		t.Fatalf("actorAttrs carries the raw session id: %v", got)
	}
}

// A token without a session row has no session to fingerprint.
func TestActorAttrsLegacyTokenHasEmptySession(t *testing.T) {
	r := withPrincipal(httptest.NewRequest("POST", "/api/x", nil), Principal{UserID: 1, Username: "ARTEX", Method: AuthLegacyToken})
	want := []any{"actor", "user", "actor_user_id", int64(1), "actor_username", "ARTEX",
		"actor_session", "", "actor_method", "legacy_token", "actor_ip", "192.0.2.1"}
	if got := actorAttrs(r, nil); !reflect.DeepEqual(got, want) {
		t.Fatalf("actorAttrs = %#v, want %#v", got, want)
	}
}

func TestActorAttrsWithoutPrincipalIsUnauthenticated(t *testing.T) {
	r := httptest.NewRequest("POST", "/api/x", nil)
	want := []any{"actor", "unauthenticated", "actor_ip", "192.0.2.1"}
	if got := actorAttrs(r, nil); !reflect.DeepEqual(got, want) {
		t.Fatalf("actorAttrs = %#v, want %#v", got, want)
	}
}

func TestActorSystemAndSourced(t *testing.T) {
	if got, want := systemActor("sandbox"), []any{"actor", "system", "source", "sandbox"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("systemActor = %#v, want %#v", got, want)
	}
	r := httptest.NewRequest("POST", "/api/x", nil)
	want := []any{"source", "user_batch", "actor", "unauthenticated", "actor_ip", "192.0.2.1"}
	if got := sourcedActor("user_batch", r, nil); !reflect.DeepEqual(got, want) {
		t.Fatalf("sourcedActor = %#v, want %#v", got, want)
	}
}

func TestActorPatternDigest(t *testing.T) {
	// sha256("abc") is the FIPS 180-2 test vector ba7816bf8f01cfea414140de5dae2223...
	if got, want := patternDigest("abc"), "ba7816bf8f01cfea"; got != want {
		t.Fatalf("patternDigest = %q, want %q", got, want)
	}
}

// (c) A rule toggled through the production handler chain logs the rule,
// its new state and the signed-in user, and only a digest of the pattern.
func TestInterceptRuleToggleLogsActor(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	const pattern = "actor-audit-secret-pattern-4d1c"
	rule, err := m.pg.CreateInterceptRule("actor audit toggle", "tool_input", "string", pattern, "deny", "", 0, true, false, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteInterceptRule(rule.ID) })

	f := memPrincipalFixture(t)
	f.s.m = m
	now := time.Now()
	jti := f.session(t, f.artex, now.Add(time.Hour))
	tok := signed(t, f.s.jwtKey, claimsFor(f.artex.Username, jti, 3, now, now.Add(time.Hour)))
	mux := newAPIMux()
	f.s.handle(mux, "POST /api/intercept/rules/{id}/toggle", perm.Authenticated, f.s.interceptToggleRule)
	h := f.s.handlerFor(mux)

	buf := captureSlog(t)
	r := httptest.NewRequest("POST", fmt.Sprintf("/api/intercept/rules/%d/toggle", rule.ID), strings.NewReader(`{"enabled":false}`))
	r.Header.Set("Authorization", "Bearer "+tok)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("toggle status %d body=%s", w.Code, w.Body.String())
	}
	line := logLineWith(t, buf, `msg="[intercept] rule toggled"`)
	want := fmt.Sprintf(` rule_id=%d name="actor audit toggle" action=deny enabled=false pattern_sha256=%s actor=user actor_user_id=1 actor_username=ARTEX actor_session=%s actor_method=password actor_ip=192.0.2.1`,
		rule.ID, patternDigest(pattern), sessionTag(jti))
	if !strings.HasSuffix(line, want) {
		t.Fatalf("toggle log line:\n%s\nwant suffix:\n%s", line, want)
	}
	for _, secret := range []string{pattern, jti, tok} {
		if strings.Contains(buf.String(), secret) {
			t.Fatalf("log carries %q:\n%s", secret, buf.String())
		}
	}
	// Positive twin: the rule really is disabled, so the line reports the change made.
	if got, err := interceptRuleByID(m.pg, rule.ID); err != nil || got == nil || got.Enabled {
		t.Fatalf("rule after toggle = %+v, want disabled", got)
	}
}

// The trusted-proxy prefix the twins below use: httptest's RemoteAddr host.
var actorTestProxy = []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}
