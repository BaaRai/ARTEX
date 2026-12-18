package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

func usageWindow(t *testing.T, snap []ClaudeUsageCredential, cred, window string) ClaudeUsageWindow {
	t.Helper()
	for _, c := range snap {
		if c.Credential != cred {
			continue
		}
		for _, w := range c.Windows {
			if w.Window == window {
				return w
			}
		}
	}
	t.Fatalf("no %s reading for %s in %+v", window, cred, snap)
	return ClaudeUsageWindow{}
}

func TestClaudeUsageKeepsLatestReadingPerWindow(t *testing.T) {
	u := newBridgeWindows()
	now := time.Unix(1_800_000_000, 0)
	fiveReset := now.Add(3 * time.Hour).Unix()
	weekReset := now.Add(72 * time.Hour).Unix()
	a := ClaudeCredentialKey("sk-ant-oat01-USAGE-A-TESTONLY")

	u.record(a, bridgeRateLimit{Status: "allowed", RateLimitType: "seven_day", Utilization: f64(0.4), ResetsAt: weekReset}, now)
	u.record(a, bridgeRateLimit{Status: "allowed", RateLimitType: "five_hour", Utilization: f64(0.2), ResetsAt: fiveReset}, now)
	u.record(a, bridgeRateLimit{Status: "allowed", RateLimitType: "seven_day_opus", Utilization: f64(0.1), ResetsAt: weekReset}, now)
	later := now.Add(10 * time.Minute)
	u.record(a, bridgeRateLimit{Status: "allowed_warning", RateLimitType: "five_hour", Utilization: f64(0.92), ResetsAt: fiveReset, IsUsingOverage: true, OverageStatus: "allowed"}, later)
	u.record(a, bridgeRateLimit{Status: "allowed", Utilization: f64(0.5)}, later) // no window: not recorded
	u.record("", bridgeRateLimit{Status: "allowed", RateLimitType: "five_hour", Utilization: f64(0.5)}, later)

	snap := u.snapshot(later)
	if len(snap) != 1 || len(snap[0].Windows) != 3 {
		t.Fatalf("snapshot %+v", snap)
	}
	var order []string
	for _, w := range snap[0].Windows {
		order = append(order, w.Window)
	}
	if got := strings.Join(order, ","); got != "five_hour,seven_day,seven_day_opus" {
		t.Fatalf("window order %s", got)
	}
	five := usageWindow(t, snap, a, "five_hour")
	if *five.Utilization != 0.92 || five.Status != "allowed_warning" || !five.UsingOverage || five.OverageStatus != "allowed" ||
		!five.ObservedAt.Equal(later) || !five.ResetsAt.Equal(time.Unix(fiveReset, 0)) || five.Reset {
		t.Fatalf("five_hour not the newer reading: %+v", five)
	}
	if w := usageWindow(t, snap, a, "seven_day"); *w.Utilization != 0.4 || !w.ObservedAt.Equal(now) {
		t.Fatalf("seven_day %+v", w)
	}
	*five.Utilization = 0
	if w := usageWindow(t, u.snapshot(later), a, "five_hour"); *w.Utilization != 0.92 {
		t.Fatal("a snapshot shares state with the store")
	}
}

func TestClaudeUsageReportsResetWindows(t *testing.T) {
	u := newBridgeWindows()
	now := time.Unix(1_800_000_000, 0)
	a := ClaudeCredentialKey("sk-ant-oat01-USAGE-A-TESTONLY")
	u.record(a, bridgeRateLimit{Status: "rejected", RateLimitType: "five_hour", Utilization: f64(1), ResetsAt: now.Add(time.Hour).Unix()}, now)
	u.record(a, bridgeRateLimit{Status: "allowed", RateLimitType: "seven_day", Utilization: f64(0.3), ResetsAt: now.Add(48 * time.Hour).Unix()}, now)

	after := now.Add(time.Hour)
	snap := u.snapshot(after)
	five := usageWindow(t, snap, a, "five_hour")
	if !five.Reset || five.Utilization != nil || five.ResetsAt != nil || five.Status != "" || !five.ObservedAt.Equal(now) {
		t.Fatalf("a window past its reset must read as reset: %+v", five)
	}
	if w := usageWindow(t, snap, a, "seven_day"); w.Reset || *w.Utilization != 0.3 {
		t.Fatalf("seven_day %+v", w)
	}
	u.record(a, bridgeRateLimit{Status: "allowed", RateLimitType: "five_hour", Utilization: f64(0.05), ResetsAt: after.Add(5 * time.Hour).Unix()}, after)
	if w := usageWindow(t, u.snapshot(after), a, "five_hour"); w.Reset || *w.Utilization != 0.05 {
		t.Fatalf("a new reading after the reset: %+v", w)
	}
}

func TestClaudeUsageGroupsByCredential(t *testing.T) {
	u := newBridgeWindows()
	now := time.Unix(1_800_000_000, 0)
	tokA, tokB := "sk-ant-oat01-USAGE-A-TESTONLY", "sk-ant-oat01-USAGE-B-TESTONLY"
	a, b := ClaudeCredentialKey(tokA), ClaudeCredentialKey(tokB)
	u.record(a, bridgeRateLimit{Status: "allowed", RateLimitType: "five_hour", Utilization: f64(0.7)}, now)
	u.record(b, bridgeRateLimit{Status: "allowed", RateLimitType: "five_hour", Utilization: f64(0.1)}, now)

	snap := u.snapshot(now)
	if len(snap) != 2 {
		t.Fatalf("snapshot %+v", snap)
	}
	if *usageWindow(t, snap, a, "five_hour").Utilization != 0.7 || *usageWindow(t, snap, b, "five_hour").Utilization != 0.1 {
		t.Fatalf("readings mixed between logins: %+v", snap)
	}
	raw, _ := json.Marshal(snap)
	if strings.Contains(string(raw), tokA) || strings.Contains(string(raw), tokB) || strings.Contains(string(raw), "sk-ant") {
		t.Fatalf("a token reached the snapshot: %s", raw)
	}
}

// The sidecar's rate_limit events reach the usage store of the reporting
// session's login.
func TestClaudeBridgeRecordsRateLimitReadings(t *testing.T) {
	h, _ := newFakeBridgeHost(t, time.Hour)
	p := newFakeBridgeProvider(t, h)
	ctx := transcript.WithSessionID(context.Background(), "exp1-worker-u1")
	if _, _, _, err := bridgeCall(ctx, p, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("warn:0.5")}, Tools: []llm.ToolSchema{bridgeLookupTool}}); err != nil {
		t.Fatal(err)
	}
	w := usageWindow(t, h.windows.snapshot(time.Now()), p.credential, "seven_day")
	if w.Utilization == nil || *w.Utilization != 0.5 || w.Status != "allowed_warning" {
		t.Fatalf("seven_day reading %+v", w)
	}
}
