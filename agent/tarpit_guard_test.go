package agent

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestTarpitDetectorCatchesSyntheticLabyrinth(t *testing.T) {
	d := NewTarpitDetector()
	var triggeredReason string
	for i := 0; i < tarpitSkeletonThreshold; i++ {
		u := fmt.Sprintf("https://target.example.com/maze/room-%d", i)
		body := fmt.Sprintf("<html><head><title>Room %d</title></head><body><main><h1>Article %d</h1><p>Synthetic text %d</p><a href=\"/maze/room-%d\">Next</a></main></body></html>", i, i, i, i+1)
		if r := d.Observe(TarpitObservation{URL: u, Body: body, Latency: 40 * time.Millisecond}); r != "" {
			triggeredReason = r
		}
	}
	if triggeredReason == "" {
		t.Fatal("expected tarpit detector to trigger on synthetic labyrinth subtree")
	}

	// 1 grace call allowed; subsequent call on the same subtree is capped with guidance.
	if block, _ := d.CheckBeforeCall("https://target.example.com/maze/room-99"); block {
		t.Fatal("expected 1 grace call before capping branch")
	}
	block, reason := d.CheckBeforeCall("https://target.example.com/maze/room-100")
	if !block || !strings.Contains(reason, "[Tarpit guard]") {
		t.Fatalf("expected tarpit cap on subsequent labyrinth call: block=%v reason=%q", block, reason)
	}

	// Other subtrees on the same host stay completely unblocked.
	if blockOther, _ := d.CheckBeforeCall("https://target.example.com/api/v1/users"); blockOther {
		t.Fatal("unrelated subtree on same host must not be blocked")
	}
}

func TestTarpitDetectorDoesNotTriggerOnPaginatedAPI(t *testing.T) {
	d := NewTarpitDetector()
	for page := 1; page <= 20; page++ {
		u := fmt.Sprintf("https://api.example.com/v1/orders?page=%d&limit=25", page)
		body := fmt.Sprintf(`{"items":[{"id":%d,"total":19.99}],"page":%d,"has_more":true}`, page, page)
		if r := d.Observe(TarpitObservation{URL: u, Body: body, Latency: 35 * time.Millisecond}); r != "" {
			t.Fatalf("false tarpit trigger on paginated API page %d: %s", page, r)
		}
		if block, reason := d.CheckBeforeCall(u); block {
			t.Fatalf("paginated API unexpectedly blocked on page %d: %s", page, reason)
		}
	}
}

func TestTarpitDetectorCatchesBimodalLatencyAnomaly(t *testing.T) {
	d := NewTarpitDetector()
	// Establish fast baseline on real routes (20ms).
	for i := 0; i < tarpitFastBaselineMin; i++ {
		d.Observe(TarpitObservation{
			URL:     fmt.Sprintf("https://app.example.com/api/health/%d", i),
			Body:    `{"ok":true}`,
			Latency: 20 * time.Millisecond,
		})
	}
	// Hit slow LLM-honeypot subtree (2500ms) across distinct paths with unique bodies.
	var reason string
	for i := 0; i < tarpitSlowCountMin; i++ {
		r := d.Observe(TarpitObservation{
			URL:     fmt.Sprintf("https://app.example.com/internal/debug-%d", i),
			Body:    fmt.Sprintf("plain unique response %d", i),
			Latency: 2500 * time.Millisecond,
		})
		if r != "" {
			reason = r
		}
	}
	if reason == "" || !strings.Contains(reason, "fast baseline") {
		t.Fatalf("expected bimodal latency anomaly trigger, got %q", reason)
	}
}

func TestTarpitHooksAllowsWriteToolsWhenSubtreeCapped(t *testing.T) {
	t.Setenv(TarpitGuardEnv, "")
	hooks := TarpitHooks(nil)
	th := hooks.(*tarpitHooks)
	for i := 0; i < tarpitSkeletonThreshold; i++ {
		u := fmt.Sprintf("https://trap.example.com/docs/p-%d", i)
		in := []byte(fmt.Sprintf(`{"url":%q}`, u))
		res := []byte(fmt.Sprintf("<html><body><article><h2>%d</h2><p>body</p><a href='/docs/p-%d'>next</a></article></body></html>", i, i+1))
		hooks.PreToolUse(context.Background(), "WebFetch", in)
		hooks.PostToolUse(context.Background(), "WebFetch", in, res, false)
	}
	// Consume grace call, then verify next WebFetch on /docs is capped while record_fact stays allowed.
	hooks.PreToolUse(context.Background(), "WebFetch", []byte(`{"url":"https://trap.example.com/docs/p-99"}`))
	blocked, reason, _ := hooks.PreToolUse(context.Background(), "WebFetch", []byte(`{"url":"https://trap.example.com/docs/p-100"}`))
	if !blocked || !strings.Contains(reason, "[Tarpit guard]") {
		t.Fatalf("expected WebFetch capped on tarpit subtree: blocked=%v reason=%q", blocked, reason)
	}
	if recBlock, _, _ := hooks.PreToolUse(context.Background(), "record_fact", []byte(`{"facts":[{"summary":"suspected trap"}]}`)); recBlock {
		t.Fatal("tarpit guard must never block record_fact")
	}
	_ = th
}

func TestTarpitGuardOptOutEnv(t *testing.T) {
	t.Setenv(TarpitGuardEnv, "0")
	if tarpitGuardEnabled() {
		t.Fatal("expected ARTEX_TARPIT_GUARD=0 to disable guard")
	}
	if got := TarpitHooks(nil); got != nil {
		t.Fatal("expected TarpitHooks(nil) to return nil when disabled")
	}
}
