package intercept

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/Autumn-27/artex/db"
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
