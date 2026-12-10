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

// workerProjectionIntent adds a running intent on api.alpha.test and returns it.
func workerProjectionIntent(t *testing.T, ts *db.ExplorationStore) *db.Node {
	t.Helper()
	id, err := ts.AddNode(db.KindIntent, map[string]any{
		"summary": "Test admin authorization on https://api.alpha.test/admin",
	}, 8, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := ts.GetNode(id)
	if err != nil || intent == nil {
		t.Fatalf("GetNode intent: %v", err)
	}
	return intent
}

// The projection keeps what the operator wrote for the task: the task and its
// goal, the goal nodes and the operator's own hints stay outside the data
// envelope, in the same block as in the full overview, and a hint written by an
// agent is framed with its text.
func TestWorkerIntentProjectionKeepsOperatorBlock(t *testing.T) {
	ts := guardTaskStore(t)
	tools := NewToolSet(ts, "worker")
	if _, err := ts.AddGoal(map[string]any{"text": "GOAL_NODE_TEXT read the admin report"}, "human"); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.AddNode(db.KindHint, map[string]any{"text": "OPERATOR_HINT_TEXT stay off /payments"}, 0, "active", operatorHintOrigin, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.AddNode(db.KindHint, map[string]any{"text": "AGENT_HINT_TEXT the login form looks injectable"}, 0, "active", "worker-2", nil); err != nil {
		t.Fatal(err)
	}
	intent := workerProjectionIntent(t, ts)

	ctx := context.Background()
	env := newDataEnvelope()
	out := renderWorkerIntentProjection(tools.buildWorkerIntentProjection(ctx, intent), env)
	inside, outside := splitFrames(t, out, env.nonce)
	// guardTaskStore sets the task goal to "exercise the goal and hint guards".
	for _, op := range []string{"exercise the goal and hint guards", "GOAL_NODE_TEXT", "OPERATOR_HINT_TEXT"} {
		if !strings.Contains(outside, op) || strings.Contains(inside, op) {
			t.Errorf("operator text %q is not only outside the frames: %s", op, out)
		}
	}
	if !strings.Contains(inside, "AGENT_HINT_TEXT") || strings.Contains(outside, "AGENT_HINT_TEXT") {
		t.Errorf("agent hint text is not only inside the frames: %s", out)
	}
	if !strings.Contains(inside, "api.alpha.test") {
		t.Errorf("projection frame lost the target host: %s", out)
	}

	// The operator block is the one a worker gets from the full overview.
	operatorBlock := func(s string) string {
		_, rest, found := strings.Cut(s, "\n\n[Operator (")
		if !found {
			return ""
		}
		block, _, _ := strings.Cut(rest, "\n\n")
		return block
	}
	full := renderWorkerGraphOverview(tools.graphOverviewDataFor(ctx, false), newDataEnvelope())
	if want, got := operatorBlock(full), operatorBlock(out); want == "" || got != want {
		t.Errorf("operator block differs from the full overview:\n got: %q\nwant: %q", got, want)
	}
	// This task has no credentials: no empty section is printed for them.
	if strings.Contains(out, "[Counters, intents and coverage]") {
		t.Errorf("empty counters section printed: %s", out)
	}
}

// Task credentials are not filtered by the intent's host: an account declared
// for a parent domain reaches a worker testing a subdomain. The operator's entry
// and the usage note stay outside the data envelope; the entry recorded by an
// agent is framed.
func TestWorkerIntentProjectionKeepsTaskCredentials(t *testing.T) {
	d, ts, taskID := impactFixture(t)
	ensureTestSecrets(t, d)
	for _, in := range []db.TaskCredentialInput{
		{Domain: "alpha.test", Username: "op-user", Password: "fixture-only-not-a-real-secret", Source: "user", Note: "OPERATOR_CRED_NOTE"},
		{Domain: "alpha.test", Username: "bot-user", Password: "fixture-only-not-a-real-secret", Source: agentCredentialSource, Note: "AGENT_CRED_NOTE"},
	} {
		if _, err := ts.UpsertTaskCredential(taskID, in); err != nil {
			t.Fatal(err)
		}
	}
	tools := NewToolSet(ts, "worker")
	tools.SetTaskID(taskID)

	proj := tools.buildWorkerIntentProjection(context.Background(), workerProjectionIntent(t, ts))
	if len(proj.TargetHosts) != 1 || proj.TargetHosts[0] != "api.alpha.test" {
		t.Fatalf("unexpected target hosts: %v", proj.TargetHosts)
	}
	env := newDataEnvelope()
	out := renderWorkerIntentProjection(proj, env)
	inside, outside := splitFrames(t, out, env.nonce)
	for _, op := range []string{"op-user", "OPERATOR_CRED_NOTE", "test accounts for this task"} {
		if !strings.Contains(outside, op) || strings.Contains(inside, op) {
			t.Errorf("operator credential text %q is not only outside the frames: %s", op, out)
		}
	}
	for _, derived := range []string{"bot-user", "AGENT_CRED_NOTE"} {
		if !strings.Contains(inside, derived) || strings.Contains(outside, derived) {
			t.Errorf("agent credential text %q is not only inside the frames: %s", derived, out)
		}
	}
}
