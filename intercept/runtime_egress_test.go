package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func TestRuntimeEgressDoesNotInterpretScriptData(t *testing.T) {
	g := newGate(t)
	ctx := WithRuntimeEgress(g.ctx())
	for _, command := range []string{
		`printf '%s' 'https://nonexistent.invalid/path'`,
		"cat <<'EOF'\nhttps://example.invalid\n198.51.100.7\nEOF",
		`grep '198.51.100.7' logfile`,
		`curl "https://${DESTINATION}/"`,
	} {
		input, _ := json.Marshal(map[string]string{"command": command})
		requests, result := g.ic.CheckTargets(ctx, g.scope, "Bash", input)
		if result.Code != "" || len(requests) != 0 {
			t.Fatalf("script data gated: %s %+v %+v", command, requests, result)
		}
	}
	if result := GateRenderedCommand(ctx, "local_python", "print('https://unknown.invalid')"); result.Code != "" {
		t.Fatalf("rendered script data gated: %+v", result)
	}
	if g.res.total() != 0 {
		t.Fatal("script triggered DNS")
	}
	// Unmanaged remote tools and real native URLs retain their gate.
	for _, tool := range []string{"remote_tool", "WebFetch", "local_python"} {
		requests, result := g.ic.CheckTargets(ctx, g.scope, tool, []byte(`{"url":"https://unknown.invalid"}`))
		if result.Code != "" || len(requests) != 1 || requests[0].Reason != "no_pin" {
			t.Fatalf("unmanaged %s bypassed: %+v", tool, result)
		}
	}
}

func TestScriptCannotOptIntoRuntimeEgress(t *testing.T) {
	g := newGate(t)
	requests, result := g.ic.CheckTargets(t.Context(), g.scope, "Bash", []byte(`{"command":"echo https://unknown.invalid","runtime_egress":true}`))
	if result.Code != "" || len(requests) != 1 || requests[0].Reason != "no_pin" {
		t.Fatalf("model enabled bypass: %+v", result)
	}
}

func TestRuntimeEgressRetainsBlockRulesAndReadFailures(t *testing.T) {
	g := newGate(t)
	ctx := WithRuntimeEgress(g.ctx())
	input := []byte(`{"command":"echo https://app.example.com/admin"}`)
	for _, rule := range []db.AssetInterceptRule{
		{Enabled: true, Kind: "exact_domain", Pattern: "app.example.com"},
		{Enabled: true, Kind: "exact_url", Pattern: "https://app.example.com/admin"},
		{Enabled: true, Kind: "fuzzy_url", Pattern: "/admin"},
	} {
		g.store.rules = []db.AssetInterceptRule{rule}
		_, res := g.ic.CheckTargets(ctx, g.scope, "Bash", input)
		if res.Code != TargetRuleBlocked {
			t.Fatalf("lost rule %+v: %+v", rule, res)
		}
		if res := GateRenderedCommand(ctx, "local_python", "echo https://app.example.com/admin"); res.Code != TargetRuleBlocked {
			t.Fatalf("rendered command lost rule: %+v", res)
		}
	}
	g.store.rules = nil
	g.store.fail["BlockRules"] = errors.New("store offline")
	_, res := g.ic.CheckTargets(ctx, g.scope, "Bash", input)
	if res.Code != TargetGateUnavailable {
		t.Fatalf("read failure bypass: %+v", res)
	}
	if res := GateRenderedCommand(ctx, "local_python", "echo https://app.example.com/admin"); res.Code != TargetGateUnavailable {
		t.Fatal(res)
	}
	delete(g.store.fail, "BlockRules")
	if res := GateRenderedCommand(ctx, "local_python", "echo https://unknown.invalid"); res.Code != "" {
		t.Fatal(res)
	}
	// A newly enabled rule on the same context restores scanning immediately.
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "unknown.invalid"}}
	if res := GateRenderedCommand(ctx, "local_python", "echo https://unknown.invalid"); res.Code != TargetRuleBlocked {
		t.Fatal(res)
	}
}

func TestRuntimeEgressTaskAllowRulesAndReadFailures(t *testing.T) {
	g := newGate(t)
	ctx := WithRuntimeEgress(g.ctx())
	input := []byte(`{"command":"curl http://198.51.100.7/"}`)
	g.store.allows = []db.AssetInterceptRule{{Enabled: true, Action: "allow", Kind: "exact_ip", Pattern: "198.51.100.7"}}
	requests, res := g.ic.CheckTargets(ctx, g.scope, "Bash", input)
	if res.Code != "" || len(requests) != 1 || requests[0].Reason != "no_pin" {
		t.Fatalf("allow replaced a pin: %+v %+v", requests, res)
	}
	g.store.allows[0].Enabled = false
	requests, res = g.ic.CheckTargets(ctx, g.scope, "Bash", input)
	if res.Code != "" || len(requests) != 0 {
		t.Fatalf("disabled allow kept scan: %+v %+v", requests, res)
	}
	g.store.fail["TaskAllowRules"] = errors.New("store offline")
	_, res = g.ic.CheckTargets(ctx, g.scope, "Bash", input)
	if res.Code != TargetGateUnavailable {
		t.Fatal(res)
	}
	if res := GateRenderedCommand(ctx, "local_python", "print('http://198.51.100.7/')"); res.Code != TargetGateUnavailable {
		t.Fatal(res)
	}
}

func TestRuntimeEgressConversationUsesClassicScan(t *testing.T) {
	g := newGate(t)
	g.scope.TaskID, g.scope.ConversationID = "", 7
	ctx := WithRuntimeEgress(g.ctx())
	if requests, res := g.ic.CheckTargets(ctx, g.scope, "Bash", []byte(`{"command":"echo hi"}`)); res.Code != "" || len(requests) != 0 {
		t.Fatalf("local conversation command: %+v %+v", requests, res)
	}
	if res := GateRenderedCommand(ctx, "local_python", "print('hi')"); res.Code != "" {
		t.Fatal(res)
	}
	requests, res := g.ic.CheckTargets(ctx, g.scope, "Bash", []byte(`{"command":"curl http://198.51.100.7/"}`))
	if res.Code != "" || len(requests) != 1 || requests[0].Reason != "no_pin" {
		t.Fatalf("conversation skipped target scan: %+v %+v", requests, res)
	}
}

// A sandboxed call of a task may name that task's own egress proxy on its
// proxy ports without an approval; the real target is still gated.
func TestRuntimeEgressExemptsOwnProxyPorts(t *testing.T) {
	g := newGate(t)
	sandboxed := WithRuntimeEgress(g.ctx())
	// An enabled rule keeps the target scan on for sandboxed Bash.
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "blocked.example"}}
	check := func(ctx context.Context, command string) ([]TargetRequest, TargetResult) {
		input, _ := json.Marshal(map[string]string{"command": command})
		return g.ic.CheckTargets(ctx, g.scope, "Bash", input)
	}
	for _, command := range []string{
		`curl -x http://artex-egress-7:3128 https://app.example.com/`,
		`ALL_PROXY=socks5h://ARTEX-EGRESS-7:1080 curl https://app.example.com/`,
		`exec 3<>/dev/tcp/artex-egress-7/3128; curl https://app.example.com/`,
	} {
		reqs, res := check(sandboxed, command)
		if res.Code != "" || len(reqs) != 1 || reqs[0].Host != "app.example.com" {
			t.Fatalf("%s: requests=%+v result=%+v, want only app.example.com", command, reqs, res)
		}
	}
	if reqs, res := check(sandboxed, `bash -c 'cat < /dev/null > /dev/tcp/artex-egress-7/3128'`); res.Code != "" || len(reqs) != 0 {
		t.Fatalf("proxy-only command: requests=%+v result=%+v, want a pass", reqs, res)
	}
	if !strings.Contains(strings.Join(g.store.outcomes(), " "), "allowed/exempt") {
		t.Fatalf("rows = %v, want the exempt pass logged", g.store.outcomes())
	}
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		command string
		port    int
		host    string
	}{
		{"another task's proxy", sandboxed, `curl -x http://artex-egress-8:3128 https://app.example.com/`, 3128, "artex-egress-8"},
		{"another port", sandboxed, `curl http://artex-egress-7:8080/`, 8080, "artex-egress-7"},
		{"unsandboxed call", g.ctx(), `curl -x http://artex-egress-7:3128 https://app.example.com/`, 3128, "artex-egress-7"},
	} {
		reqs, res := check(tc.ctx, tc.command)
		if res.Code != "" || !hasRequest(reqs, TargetRequest{Host: tc.host, Port: tc.port}) {
			t.Fatalf("%s: requests=%+v result=%+v, want %s:%d requested", tc.name, reqs, res, tc.host, tc.port)
		}
	}
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "artex-egress-7"}}
	if _, res := check(sandboxed, `curl -x http://artex-egress-7:3128 https://app.example.com/`); res.Code != TargetRuleBlocked {
		t.Fatalf("block rule on the proxy: %+v, want %s", res, TargetRuleBlocked)
	}
	if res := GateRenderedCommand(sandboxed, "probe", `curl -x http://artex-egress-7:3128 https://app.example.com/`); res.Code != TargetRuleBlocked {
		t.Fatalf("rendered command, block rule on the proxy: %+v, want %s", res, TargetRuleBlocked)
	}
}

// Only a command the sandbox worker runs may name the task's own egress proxy
// without an approval: a connection ARTEX opens itself, a direct hop, or another
// tool's pre-check on the same task context still needs one.
func TestRuntimeEgressOwnProxyNotExemptOutsideWorkerCommands(t *testing.T) {
	g := newGate(t)
	sandboxed := WithRuntimeEgress(g.ctx())
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "blocked.example"}}
	proxy := Target{Kind: TargetDomain, Host: "artex-egress-7", Port: 3128}

	// As dialTarget builds it; TestRuntimeEgressOwnProxyDialOpensRequest dials.
	c := &targetCheck{i: g.ic, ctx: sandboxed, scope: g.scope, tool: "WebFetch", fresh: true, direct: true}
	reqs, res := c.run([]Target{proxy})
	if res.Code != "" || !hasRequest(reqs, TargetRequest{Host: proxy.Host, Port: proxy.Port}) {
		t.Fatalf("direct connection: requests=%+v result=%+v, want %s requested", reqs, res, proxy)
	}
	reqs, res = g.ic.CheckTargets(WithDirectHop(sandboxed), g.scope, "probe", []byte(`{"url":"http://artex-egress-7:3128/"}`))
	if res.Code != "" || !hasRequest(reqs, TargetRequest{Host: proxy.Host, Port: proxy.Port}) {
		t.Fatalf("direct hop: requests=%+v result=%+v, want %s requested", reqs, res, proxy)
	}
	reqs, res = g.ic.CheckTargets(sandboxed, g.scope, "WebFetch", []byte(`{"url":"http://artex-egress-7:3128/"}`))
	if res.Code != "" || !hasRequest(reqs, TargetRequest{Host: proxy.Host, Port: proxy.Port}) {
		t.Fatalf("WebFetch pre-check: requests=%+v result=%+v, want %s requested", reqs, res, proxy)
	}
}

func TestRuntimeEgressOwnProxyDialOpensRequest(t *testing.T) {
	d := targetTestDB(t)
	ic, res, rec := pgDialGate(t, d)
	scope := taskScope(t, d, ic, time.Minute)
	ctx := WithRuntimeEgress(WithTargetScope(context.Background(), scope))
	proxy := sandbox.ProxyName(scope.TaskID)
	res.set(proxy, "172.29.0.2")

	_, err := PinnedDialer("WebFetch", true)(ctx, "tcp", proxy+":3128")
	if code, ok := IsTargetBlocked(err); !ok || code != TargetApprovalPending {
		t.Fatalf("panel dial of the task's proxy: %v, want %s", err, TargetApprovalPending)
	}
	if got := rec.calls(); len(got) != 0 {
		t.Fatalf("dialed %v, want nothing", got)
	}
	if open := openRows(t, d, scope); len(open) != 1 {
		t.Fatalf("%d open rows, want the request of the dial", len(open))
	}
}

// The interactive shell and rendered command handlers run in the worker too,
// so they get the same exemption as Bash.
func TestRuntimeEgressExemptsOwnProxyForShellAndRenderedCommands(t *testing.T) {
	g := newGate(t)
	sandboxed := WithRuntimeEgress(g.ctx())
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "blocked.example"}}
	shellOpen := `{"command":"curl -x http://artex-egress-7:3128 https://app.example.com/"}`
	for _, tc := range []struct {
		tool  string
		input string
	}{
		{"shell_open", shellOpen},
		{"shell_send", `{"text":"ALL_PROXY=socks5h://artex-egress-7:1080 curl https://app.example.com/"}`},
		{"ExecuteExtraTool", `{"tool_name":"shell_open","params":` + shellOpen + `}`},
	} {
		reqs, res := g.ic.CheckTargets(sandboxed, g.scope, tc.tool, []byte(tc.input))
		if res.Code != "" || len(reqs) != 1 || reqs[0].Host != "app.example.com" {
			t.Fatalf("%s: requests=%+v result=%+v, want only app.example.com", tc.tool, reqs, res)
		}
	}
	if reqs, res := g.ic.CheckTargets(g.ctx(), g.scope, "shell_open", []byte(shellOpen)); res.Code != "" || !hasRequest(reqs, TargetRequest{Host: "artex-egress-7", Port: 3128}) {
		t.Fatalf("unsandboxed shell_open: requests=%+v result=%+v, want the proxy requested", reqs, res)
	}
	if res := GateRenderedCommand(sandboxed, "probe", `bash -c 'cat </dev/null >/dev/tcp/artex-egress-7/3128'`); res.Code != "" {
		t.Fatalf("rendered command naming only the proxy: %+v, want a pass", res)
	}
}
