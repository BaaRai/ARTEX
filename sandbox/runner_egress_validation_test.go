package sandbox

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// putEgress sends one raw body to the runner endpoint and reports the status.
func putEgress(t *testing.T, rs *RunnerServer, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, "/v1/egress-upstream-proxy", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer tok-egress")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	rs.Handler().ServeHTTP(rec, req)
	return rec
}

// A payload that does not carry an explicit intent is not a request to change
// anything: it must answer 400 and leave the runner state alone. Before this,
// a bare `{}` and trailing data both answered 200, and trailing data after a
// proxy still cleared or replaced the upstream.
func TestEgressUpstreamRejectsPayloadsWithoutExplicitIntent(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"empty object", `{}`},
		{"empty body", ``},
		{"null", `null`},
		{"empty proxy", `{"proxy":""}`},
		{"blank proxy", `{"proxy":"   "}`},
		{"restore with a proxy", `{"proxy":"socks5://p.example:1080","restore_startup":true}`},
		{"unknown field", `{"proxy":"socks5://p.example:1080","other":1}`},
		{"trailing object", `{"proxy":"socks5://p.example:1080"}{"proxy":"socks5://q.example:1080"}`},
		{"trailing garbage", `{"proxy":"socks5://p.example:1080"}junk`},
		{"trailing whitespace value", `{"proxy":"socks5://p.example:1080"} 0`},
		{"not an object", `["socks5://p.example:1080"]`},
		{"oversized", `{"proxy":"socks5://` + strings.Repeat("a", 4096) + `"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := newFakeProxyDocker(t)
			rs, err := NewRunnerServer("tok-egress", "test", b)
			if err != nil {
				t.Fatal(err)
			}
			rec := putEgress(t, rs, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("status %d, want 400: %s", rec.Code, rec.Body.String())
			}
			if b.EgressUpstreamProxyConfigured() {
				t.Error("an invalid payload changed the upstream")
			}
			b.mu.Lock()
			pending := b.egressRemovalPending
			b.mu.Unlock()
			if pending {
				t.Error("an invalid payload marked a cleanup as pending")
			}
		})
	}
}

// The two valid intents still work, including restoring an empty startup value,
// which is how the panel asks for a direct connection.
func TestEgressUpstreamAcceptsTheTwoExplicitIntents(t *testing.T) {
	b, _ := newFakeProxyDocker(t)
	rs, err := NewRunnerServer("tok-egress", "test", b)
	if err != nil {
		t.Fatal(err)
	}

	rec := putEgress(t, rs, `{"proxy":"socks5://p.example:1080"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("set: status %d %s", rec.Code, rec.Body.String())
	}
	if !b.EgressUpstreamProxyConfigured() {
		t.Fatal("the upstream was not applied")
	}

	rec = putEgress(t, rs, `{"restore_startup":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("restore: status %d %s", rec.Code, rec.Body.String())
	}
	if b.EgressUpstreamProxyConfigured() {
		t.Error("restore left an upstream the runner was not started with")
	}
}

// A body of exactly the maximum size is accepted, and one byte more is not: the
// limit bounds the payload without forbidding a long one, and the boundary is
// what an off-by-one would break.
func TestEgressUpstreamBodyLimitIsExact(t *testing.T) {
	// Build a valid object and pad it with JSON whitespace to an exact size, so
	// the test fails if the cutoff ever moves: the old fixture was 546 bytes and
	// would still pass a limit lowered to 1024.
	padded := func(size int) string {
		base := `{"proxy":"socks5://p.example:1080"}`
		if size < len(base) {
			t.Fatalf("cannot pad %d bytes into a %d-byte body", len(base), size)
		}
		return base + strings.Repeat(" ", size-len(base))
	}

	for _, tc := range []struct {
		name string
		size int
		want int
	}{
		{"at the limit", maxEgressUpstreamBody, http.StatusOK},
		{"one byte over", maxEgressUpstreamBody + 1, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := padded(tc.size)
			if len(body) != tc.size {
				t.Fatalf("fixture is %d bytes, want exactly %d", len(body), tc.size)
			}
			b, _ := newFakeProxyDocker(t)
			rs, err := NewRunnerServer("tok-egress", "test", b)
			if err != nil {
				t.Fatal(err)
			}
			rec := putEgress(t, rs, body)
			if rec.Code != tc.want {
				t.Errorf("status %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
			}
			if got, want := b.EgressUpstreamProxyConfigured(), tc.want == http.StatusOK; got != want {
				t.Errorf("applied=%v, want %v", got, want)
			}
		})
	}
}

// A valid object padded past the limit and followed by junk is rejected: the
// reader cutoff must not hide the overflow from the trailing-data check.
func TestEgressUpstreamRejectsOverflowFollowedByData(t *testing.T) {
	base := `{"proxy":"socks5://p.example:1080"}`
	body := base + strings.Repeat(" ", maxEgressUpstreamBody-len(base)+1) + "junk"

	b, _ := newFakeProxyDocker(t)
	rs, err := NewRunnerServer("tok-egress", "test", b)
	if err != nil {
		t.Fatal(err)
	}
	rec := putEgress(t, rs, body)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if b.EgressUpstreamProxyConfigured() {
		t.Error("an oversized payload changed the upstream")
	}
}
