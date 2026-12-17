package sandbox

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// A stdio MCP request reaches the same task proxy as an exec request, so it
// carries the task's block rules too. A task whose proxy was built with block
// rules keeps that proxy, and its rules, when the panel calls an MCP tool.
func TestMCPRouteKeepsTheTaskDenyRules(t *testing.T) {
	f := &denyDocker{}
	b := newDenyBackend(t, f)
	rules := []DenyRule{{Kind: "exact_domain", Pattern: "admin.example.com"}, {Kind: "cidr", Pattern: "198.51.100.0/24"}}
	wantEnv, _ := json.Marshal(rules)
	if _, err := b.ensureTask(t.Context(), "t1", []string{"example.com"}, nil, rules, ""); err != nil {
		t.Fatal(err)
	}
	if got := f.denyEnvs(); !slices.Equal(got, []string{string(wantEnv)}) {
		t.Fatalf("proxy block rules after exec setup = %q, want %q", got, wantEnv)
	}

	rs, err := NewRunnerServer("token", "test", b)
	if err != nil {
		t.Fatal(err)
	}
	post := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/v1/tasks/t1/mcp", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer token")
		w := httptest.NewRecorder()
		rs.Handler().ServeHTTP(w, r)
		return w
	}
	// The same panel state as the exec setup above: same scope, same rules.
	w := post(`{"server":"fixture","method":"list","timeout_ms":5000,"scope_domains":["example.com"],"deny_rules":` + string(wantEnv) + `}`)
	if w.Code == http.StatusBadRequest {
		t.Fatalf("an MCP request with the task's block rules was refused: %d %s", w.Code, w.Body.String())
	}
	if got := f.denyEnvs(); !slices.Equal(got, []string{string(wantEnv)}) {
		t.Fatalf("after the MCP request the task's proxies were created with block rules %q, want the one proxy with %q", got, wantEnv)
	}
	if got, want := b.tasks["t1"].scopeHash, scopeFingerprint([]string{"example.com"}, nil, rules, ""); got != want {
		t.Fatalf("task policy fingerprint after the MCP request = %q, want %q", got, want)
	}

	// A rule the policy cannot parse is refused at the door, as for exec.
	w = post(`{"server":"fixture","method":"list","timeout_ms":5000,"scope_domains":["example.com"],"deny_rules":[{"kind":"cidr","pattern":"not-a-cidr"}]}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("an MCP request with an invalid block rule: status %d, want 400", w.Code)
	}
	if got := f.denyEnvs(); len(got) != 1 {
		t.Fatalf("an invalid MCP request rebuilt the proxy: %q", got)
	}
}

// Same rebuild hazard as the deny rules, one level up: an MCP request that
// lost the operator's global proxy would rebuild the task proxy without it
// and the task would silently dial direct.
func TestMCPRouteKeepsTheTaskUpstream(t *testing.T) {
	f := &denyDocker{}
	b := newDenyBackend(t, f)
	const up = "http://corp.example:3128"
	if _, err := b.ensureTask(t.Context(), "t1", []string{"example.com"}, nil, nil, up); err != nil {
		t.Fatal(err)
	}
	rs, err := NewRunnerServer("token", "test", b)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/tasks/t1/mcp", strings.NewReader(
		`{"server":"fixture","method":"list","timeout_ms":5000,"scope_domains":["example.com"],"egress_upstream":"`+up+`"}`))
	r.Header.Set("Authorization", "Bearer token")
	w := httptest.NewRecorder()
	rs.Handler().ServeHTTP(w, r)
	// The proxy-state assertions below also hold for a request rejected at
	// the door (4xx) while the earlier ensureTask state sits unchanged; the
	// handler must actually reach the MCP call for this test to mean
	// anything.
	if w.Code >= 400 && w.Code < 500 {
		t.Fatalf("the MCP request was rejected before the handler could rebuild the proxy: %d %s", w.Code, w.Body.String())
	}
	// The MCP container 500s on this fake (as in the deny-rules test); the
	// proxy state at that point is what this test pins.
	if n := len(f.proxies); n != 1 {
		t.Fatalf("%d proxies created across exec setup and one MCP call, want 1 (no rebuild, no silent direct)", n)
	}
	if got := envValue(f.proxies[0], "ARTEX_EGRESS_UPSTREAM"); got != up {
		t.Fatalf("task proxy env ARTEX_EGRESS_UPSTREAM = %q, want %q", got, up)
	}
	if _, err := b.ensureTask(t.Context(), "t1", []string{"example.com"}, nil, nil, up); err != nil {
		t.Fatal(err)
	}
	if got, want := b.tasks["t1"].scopeHash, scopeFingerprint([]string{"example.com"}, nil, nil, up); got != want {
		t.Fatalf("task fingerprint = %q, want %q", got, want)
	}
}

// The bridge payload is marshalled from the wire request: it must carry the
// task's scope (it rebuilds the proxy policy) but never the upstream
// credentials. The MCP container is an administrator-supplied image with no
// use for the transport, and argv is world-readable on the host.
func TestMCPCallKeepsUpstreamCredentialsOutOfBridgePayload(t *testing.T) {
	f := &denyDocker{mcpOK: true}
	b := newDenyBackend(t, f)
	// The fixture is built from parts: credential-shaped literals do not
	// survive the way to disk verbatim.
	const upUser, upPass = "corp-user", "corp-pass-xyz"
	up := "http://" + upUser + ":" + upPass + "@proxy.test:3128"
	if _, err := b.ensureTask(t.Context(), "t1", []string{"example.com"}, nil, nil, up); err != nil {
		t.Fatal(err)
	}
	rs, err := NewRunnerServer("token", "test", b)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/tasks/t1/mcp", strings.NewReader(
		`{"server":"fixture","method":"list","timeout_ms":5000,"scope_domains":["example.com"],"egress_upstream":"`+up+`"}`))
	r.Header.Set("Authorization", "Bearer token")
	w := httptest.NewRecorder()
	rs.Handler().ServeHTTP(w, r)
	f.mu.Lock()
	argvs := slices.Clone(f.execArgvs)
	f.mu.Unlock()
	if len(argvs) == 0 {
		t.Fatalf("the bridge exec never reached the Docker API (status %d: %s)", w.Code, w.Body.String())
	}
	argv := argvs[0]
	// argv = [exec-wrap, <timeout>, "--", bridge, "--call", <base64url chunks>]
	i := slices.Index(argv, "--call")
	if i < 0 {
		t.Fatalf("bridge argv without a --call payload marker: %q", argv)
	}
	encoded := strings.Join(argv[i+1:], "")
	payload, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("bridge payload is not base64url: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatalf("bridge payload is not JSON: %v", err)
	}
	if v, ok := got["egress_upstream"]; ok && v != "" {
		t.Fatalf("bridge payload carries the upstream %q; the MCP container must never see the credentials", v)
	}
	basic := base64.StdEncoding.EncodeToString([]byte(upUser + ":" + upPass))
	for _, secret := range []string{upPass, basic} {
		if strings.Contains(encoded, secret) || strings.Contains(string(payload), secret) {
			t.Fatalf("bridge payload leaks %q", secret)
		}
	}
	// The task's own proxy must still be configured with the upstream.
	if got := envValue(f.proxies[0], "ARTEX_EGRESS_UPSTREAM"); got != up {
		t.Fatalf("task proxy env ARTEX_EGRESS_UPSTREAM = %q, want the configured upstream", got)
	}
}
