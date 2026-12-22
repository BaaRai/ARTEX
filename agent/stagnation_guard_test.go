package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// seedHostStreak adds count finished intents with distinct directions on host,
// which is the perceptor's host-level zero-gain streak input.
func seedHostStreak(t *testing.T, ts *db.ExplorationStore, host string, count int) {
	t.Helper()
	for i := 0; i < count; i++ {
		tag := distinctHostIntentTag(i)
		if _, err := ts.AddNode(db.KindIntent, map[string]any{
			"summary": fmt.Sprintf("Inspect route %s on https://%s/ep/%s", tag, host, tag),
		}, 1, "done", "planner", nil); err != nil {
			t.Fatalf("add done intent %d: %v", i, err)
		}
	}
}

func TestStagnationIntentMatch(t *testing.T) {
	entries := []map[string]any{
		{"direction": "Fuzz login SQLi on https://app.test/login", "repeats": 3, "since": int64(4), "action": "pivot"},
		{"host": "grind.test", "consecutive_zero_gain": 8, "since": int64(9), "action": "verify_or_close"},
		{"host": "surface.test", "consecutive_zero_gain": 8, "since": int64(9), "action": "pivot_surface"},
	}
	if e, dim := stagnationIntentMatch(entries, "  fuzz LOGIN sqli on https://app.test/login ", ""); e == nil || dim != "direction" {
		t.Fatalf("same direction must match, got entry=%v dim=%q", e, dim)
	}
	if e, dim := stagnationIntentMatch(entries, "Try a totally different class", "grind.test"); e == nil || dim != "host" {
		t.Fatalf("exhausted host must match, got entry=%v dim=%q", e, dim)
	}
	if e, _ := stagnationIntentMatch(entries, "Pivot on https://surface.test/chain", "surface.test"); e != nil {
		t.Fatalf("pivot_surface host must not refuse (surfaces remain there): %v", e)
	}
	if e, _ := stagnationIntentMatch(entries, "Try a totally different class", "other.test"); e != nil {
		t.Fatalf("unrelated host must not match: %v", e)
	}
	if e, _ := stagnationIntentMatch(entries, "Different direction entirely", ""); e != nil {
		t.Fatalf("different direction must not match: %v", e)
	}
	// Digit collapsing must not merge another service port or another actor.
	portActor := []map[string]any{
		{"direction": "Probe https://app.test:8443/admin as user1", "repeats": 3, "since": int64(4), "action": "pivot"},
	}
	if e, _ := stagnationIntentMatch(portActor, "Probe https://app.test:9443/admin as user1", ""); e != nil {
		t.Fatalf("same wording on another port must not match: %v", e)
	}
	if e, _ := stagnationIntentMatch(portActor, "Probe https://app.test:8443/admin as user2", ""); e != nil {
		t.Fatalf("same wording as another actor must not match: %v", e)
	}
	if e, dim := stagnationIntentMatch(portActor, "Probe https://app.test:8443/admin as user1", ""); e == nil || dim != "direction" {
		t.Fatalf("same endpoint and actor must match, got entry=%v dim=%q", e, dim)
	}
	// The repeat grouping keeps those dimensions apart too: /v1/status and
	// /v2/status are not three repeats of one direction.
	if directionGroupKey("Inspect /v1/status for authz gaps") == directionGroupKey("Inspect /v2/status for authz gaps") {
		t.Fatal("distinct routes share one direction group")
	}
	if directionGroupKey("Probe https://app.test:8443/admin as user1") == directionGroupKey("Probe https://app.test:8443/admin as user2") {
		t.Fatal("distinct actors share one direction group")
	}
	// Query parameter names are digit-collapsed by the fingerprint: field1 and
	// field2 are different injection targets, in grouping and in matching.
	if directionGroupKey("Inspect https://app.test/search?field1=x for injection") == directionGroupKey("Inspect https://app.test/search?field2=x for injection") {
		t.Fatal("distinct query parameters share one direction group")
	}
	params := []map[string]any{
		{"direction": "Inspect https://app.test/search?field1=x for injection", "repeats": 3, "since": int64(4), "action": "pivot"},
	}
	if e, _ := stagnationIntentMatch(params, "Inspect https://app.test/search?field2=x for injection", ""); e != nil {
		t.Fatalf("same wording on another query parameter must not match: %v", e)
	}
	if e, dim := stagnationIntentMatch(params, "Inspect https://app.test/search?field1=x for injection", ""); e == nil || dim != "direction" {
		t.Fatalf("same query parameter must match, got entry=%v dim=%q", e, dim)
	}
}

func TestAddIntentRefusesStagnationFlaggedDirection(t *testing.T) {
	ts := guardTaskStore(t)
	const summary = "Fuzz login SQLi on https://app.example.test/login"
	for i := 0; i < stagnationMinRepeats; i++ {
		if _, err := ts.AddNode(db.KindIntent, map[string]any{"summary": summary}, 1, "done", "planner", nil); err != nil {
			t.Fatalf("seed done intent %d: %v", i, err)
		}
	}
	tools := NewToolSet(ts, "planner")
	overview := tools.graphOverviewDataFor(context.Background(), true)
	warn, _ := overview["stagnation_warning"].(map[string]any)
	if warn == nil {
		t.Fatalf("expected stagnation_warning after %d repeated directions, got %+v", stagnationMinRepeats, overview)
	}

	if _, err := tools.addOneIntent(intentItem{Summary: summary}); err == nil || !strings.Contains(err.Error(), "stagnation-flagged direction") {
		t.Fatalf("re-dispatch of a flagged direction must be refused, got %v", err)
	}
	// A materially different direction on the same host is not the flagged one.
	id, err := tools.addOneIntent(intentItem{Summary: "Probe SSTI in the template renderer at https://app.example.test/render"})
	if err != nil || id <= 0 {
		t.Fatalf("materially different intent must pass, got id=%d err=%v", id, err)
	}
}

func TestAddIntentRefusesExhaustedHost(t *testing.T) {
	ts := guardTaskStore(t)
	const host = "grind.example.test"
	seedHostStreak(t, ts, host, hostZeroGainMinRuns)
	tools := NewToolSet(ts, "planner")
	overview := tools.graphOverviewDataFor(context.Background(), true)
	if !overviewHasVerifyOrClose(overview, host) {
		t.Fatalf("expected verify_or_close for %s after %d zero-gain intents, got %+v", host, hostZeroGainMinRuns, overview["stagnation_warning"])
	}

	sameHost := "Check auth bypass on https://" + host + "/admin"
	if _, err := tools.addOneIntent(intentItem{Summary: sameHost}); err == nil || !strings.Contains(err.Error(), "consecutive zero-gain") {
		t.Fatalf("intent on an exhausted host must be refused, got %v", err)
	}
	if _, err := tools.addOneIntent(intentItem{Summary: sameHost, ReopenReason: "new endpoint"}); err == nil || !strings.Contains(err.Error(), "consecutive zero-gain") {
		t.Fatalf("reopen_reason without new_evidence must still be refused, got %v", err)
	}

	if id, err := tools.addOneIntent(intentItem{Summary: "Probe the login form on https://other.example.test/login"}); err != nil || id <= 0 {
		t.Fatalf("intent on a different host must pass, got id=%d err=%v", id, err)
	}
	if id, err := tools.addOneIntent(intentItem{Summary: sameHost, ReopenReason: "new endpoint", NewEvidence: "GET /admin returns a different error"}); err != nil || id <= 0 {
		t.Fatalf("reopen_reason + new_evidence must pass, got id=%d err=%v", id, err)
	}
	// A real hypothesis of this task: an arbitrary id is not evidence.
	hypID, err := ts.AddNode(db.KindFact, map[string]any{
		"subtype": db.FactSubtypeHypothesis, "status": "open", "hypothesis": "IDOR on the users API",
	}, 0, "confirmed", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	hypRaw, _ := json.Marshal(hypID)
	if id, err := tools.addOneIntent(intentItem{Summary: "Check IDOR on https://" + host + "/api/users/1", HypothesisID: hypRaw}); err != nil || id <= 0 {
		t.Fatalf("hypothesis-anchored intent must pass, got id=%d err=%v", id, err)
	}
}

func TestStagnationGuardUsesWiredSource(t *testing.T) {
	ts := guardTaskStore(t)
	tools := NewToolSet(ts, "planner")
	tools.SetStagnationEntries(func() []map[string]any {
		return []map[string]any{{
			"host": "wired.example.test", "consecutive_zero_gain": 8, "since": int64(3), "action": "verify_or_close",
		}}
	})
	if _, err := tools.addOneIntent(intentItem{Summary: "Retry the upload on https://wired.example.test/upload"}); err == nil || !strings.Contains(err.Error(), "consecutive zero-gain") {
		t.Fatalf("wired source must drive the guard without an overview call, got %v", err)
	}
}

func TestStagnationGuardOffWithoutSource(t *testing.T) {
	ts := guardTaskStore(t)
	tools := NewToolSet(ts, "planner")
	if id, err := tools.addOneIntent(intentItem{Summary: "Ordinary first direction on https://fresh.example.test/"}); err != nil || id <= 0 {
		t.Fatalf("guard must be off when no stagnation source is set, got id=%d err=%v", id, err)
	}
}
