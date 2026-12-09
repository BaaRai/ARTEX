package agent

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestWorkerIntentProjectionFiltersUnrelatedHostsAndShrinksContext(t *testing.T) {
	ts := guardTaskStore(t)
	tools := NewToolSet(ts, "worker")

	// Parent lineage fact (does not even mention the target host, but linked to intent).
	parentFactID, err := ts.AddNode(db.KindFact, map[string]any{
		"summary": "Upstream discovery noted token header X-Internal-Auth",
	}, 5, "confirmed", "worker-0", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Target-host facts (host alpha) including a gate_constant fact.
	if _, err := ts.AddNode(db.KindFact, map[string]any{
		"summary": "GET https://api.alpha.test/admin returned 403 for anon",
		"outcome": "negative",
	}, 5, "confirmed", "worker-1", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := RecordGateConstantFact(ts, 0, GateConstantRecord{
		Host:        "api.alpha.test",
		Path:        "/login",
		Status:      401,
		SampleCount: 5,
	}); err != nil {
		t.Fatal(err)
	}

	// Target-host finding.
	if _, err := ts.AddNode(db.KindFinding, map[string]any{
		"summary":   "IDOR on https://api.alpha.test/orders/123",
		"vulnclass": "idor",
		"severity":  "high",
	}, 8, "confirmed", "worker-1", nil); err != nil {
		t.Fatal(err)
	}

	// 20 noisy facts and 3 findings on an unrelated host (beta).
	for i := 0; i < 20; i++ {
		if _, err := ts.AddNode(db.KindFact, map[string]any{
			"summary": fmt.Sprintf("Noise observation #%d on https://unrelated.beta.test/path/%d with extra details", i, i),
		}, 5, "confirmed", "worker-2", nil); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		if _, err := ts.AddNode(db.KindFinding, map[string]any{
			"summary":   fmt.Sprintf("Unrelated XSS #%d on https://unrelated.beta.test/page/%d", i, i),
			"vulnclass": "xss",
			"severity":  "medium",
		}, 7, "confirmed", "worker-2", nil); err != nil {
			t.Fatal(err)
		}
	}

	// Create intent targeting api.alpha.test and link parentFactID -> intent.
	intentID, err := ts.AddNode(db.KindIntent, map[string]any{
		"summary": "Test admin authorization bypass on https://api.alpha.test/admin",
	}, 8, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = ts.Link(parentFactID, db.RelDerivedFrom, intentID)
	intent, err := ts.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatalf("GetNode intent: %v", err)
	}

	ctx := context.Background()
	proj := tools.buildWorkerIntentProjection(ctx, intent)
	if len(proj.TargetHosts) != 1 || proj.TargetHosts[0] != "api.alpha.test" {
		t.Fatalf("unexpected target hosts: %v", proj.TargetHosts)
	}
	if proj.OmittedFacts != 20 {
		t.Fatalf("expected 20 omitted unrelated-host facts, got %d", proj.OmittedFacts)
	}
	if proj.OmittedFindings != 3 {
		t.Fatalf("expected 3 omitted unrelated-host findings, got %d", proj.OmittedFindings)
	}
	if len(proj.TargetFacts) != 3 {
		t.Fatalf("expected 3 retained facts (parent lineage + gate_constant + alpha fact), got %d: %+v", len(proj.TargetFacts), proj.TargetFacts)
	}
	if len(proj.TargetFindings) != 1 {
		t.Fatalf("expected 1 retained alpha finding, got %d", len(proj.TargetFindings))
	}

	env := newDataEnvelope()
	renderedProj := renderWorkerIntentProjection(proj, env)
	renderedFull := renderWorkerGraphOverview(tools.graphOverviewDataFor(ctx, false), env)

	if !strings.Contains(renderedProj, "field=intent_projection") {
		t.Fatalf("projection missing data envelope frame: %s", renderedProj)
	}
	if strings.Contains(renderedProj, "unrelated.beta.test") {
		t.Fatalf("projection leaked unrelated host content: %s", renderedProj)
	}
	if !strings.Contains(renderedProj, "api.alpha.test") || !strings.Contains(renderedProj, "X-Internal-Auth") {
		t.Fatalf("projection dropped target host or lineage fact: %s", renderedProj)
	}
	if len(renderedProj) >= len(renderedFull) {
		t.Fatalf("expected intent projection (%d bytes) to be smaller than full graph overview (%d bytes)", len(renderedProj), len(renderedFull))
	}
}

func TestWorkerIntentProjectionFallbackWithoutHost(t *testing.T) {
	ts := guardTaskStore(t)
	tools := NewToolSet(ts, "worker")
	for i := 0; i < 8; i++ {
		_, _ = ts.AddNode(db.KindFact, map[string]any{"summary": fmt.Sprintf("general fact %d", i)}, 5, "confirmed", "worker", nil)
	}
	intentID, _ := ts.AddNode(db.KindIntent, map[string]any{"summary": "Analyze local binary artifact"}, 5, "running", "planner", nil)
	intent, _ := ts.GetNode(intentID)

	proj := tools.buildWorkerIntentProjection(context.Background(), intent)
	if len(proj.TargetHosts) != 0 {
		t.Fatalf("expected no extracted hosts, got %v", proj.TargetHosts)
	}
	if len(proj.TargetFacts) != workerProjectionFallbackFacts || proj.OmittedFacts != 3 {
		t.Fatalf("expected %d fallback facts and 3 omitted, got %d and %d", workerProjectionFallbackFacts, len(proj.TargetFacts), proj.OmittedFacts)
	}
}

func TestWorkerFullOverviewEnvToggle(t *testing.T) {
	t.Setenv(WorkerFullOverviewEnv, "")
	if workerFullOverviewEnabled() {
		t.Fatal("expected intent projection enabled by default")
	}
	t.Setenv(WorkerFullOverviewEnv, "1")
	if !workerFullOverviewEnabled() {
		t.Fatal("expected ARTEX_WORKER_FULL_OVERVIEW=1 to enable full overview")
	}
}
