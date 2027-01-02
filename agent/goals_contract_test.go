package agent

import (
	"bytes"
	"context"
	"errors"
	"iter"
	"log"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// scriptedDecomposerProvider replays a sequence of scripted stream turns and
// records every CompletionRequest it receives.
type scriptedDecomposerProvider struct {
	mu    sync.Mutex
	turns [][]llm.StreamEvent
	err   error // fails every call after the scripted turns when set
	reqs  []llm.CompletionRequest
}

func (p *scriptedDecomposerProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.mu.Lock()
	idx := len(p.reqs)
	p.reqs = append(p.reqs, req)
	var evs []llm.StreamEvent
	if idx < len(p.turns) {
		evs = p.turns[idx]
	} else if len(p.turns) > 0 {
		evs = p.turns[len(p.turns)-1]
	}
	p.mu.Unlock()
	return func(yield func(llm.StreamEvent, error) bool) {
		if p.err != nil && idx >= len(p.turns) {
			yield(llm.StreamEvent{}, p.err)
			return
		}
		for _, ev := range evs {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (p *scriptedDecomposerProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func (p *scriptedDecomposerProvider) calls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.reqs)
}

func plainTextTurn(text string) []llm.StreamEvent {
	return []llm.StreamEvent{
		{Type: llm.SETextDelta, Text: text},
		{Type: llm.SEMessageDelta, StopReason: "end_turn"},
	}
}

func toolCallTurn(id, name, inputJSON string) []llm.StreamEvent {
	return []llm.StreamEvent{
		{Type: llm.SEToolUseStart, ToolID: id, ToolName: name},
		{Type: llm.SEToolInputJSON, Text: inputJSON},
		{Type: llm.SEMessageDelta, StopReason: "tool_use"},
	}
}

func TestDecomposeGoalsPlainTextToolCallFailsAfterSingleRetry(t *testing.T) {
	ts := guardTaskStore(t)
	prov := &scriptedDecomposerProvider{
		turns: [][]llm.StreamEvent{
			plainTextTurn(`set_goals({"goals":[{"text":"Audit auth on lab.local"}]})`),
			plainTextTurn(`set_goals({"goals":[{"text":"Audit auth on lab.local"}]})`),
			plainTextTurn(`should never be reached`),
		},
	}

	got, err := DecomposeGoals(t.Context(), prov, t.TempDir(), "Audit auth on lab.local", "planning only", nil, ts, 0, nil)
	if !errors.Is(err, ErrGoalDecompositionContract) {
		t.Fatalf("expected ErrGoalDecompositionContract, got goals=%+v err=%v", got, err)
	}
	if len(got) != 0 {
		t.Fatalf("expected no returned goals, got %+v", got)
	}
	if prov.calls() != 2 {
		t.Fatalf("expected exactly 2 LLM calls (initial + 1 retry), got %d", prov.calls())
	}
	// Verify the second call received the stricter retry prompt.
	second := prov.reqs[1]
	foundRetry := false
	for _, msg := range second.Messages {
		for _, blk := range msg.Content {
			if strings.Contains(blk.Text, "structured set_goals tool") {
				foundRetry = true
			}
		}
	}
	if !foundRetry {
		t.Fatalf("second request did not include the stricter retry instruction: %+v", second.Messages)
	}
	nodes, lerr := ts.ListByKind(db.KindGoal, 100)
	if lerr != nil {
		t.Fatal(lerr)
	}
	if len(nodes) != 0 {
		t.Fatalf("expected 0 materialized goal nodes in DB, got %d", len(nodes))
	}
}

func TestDecomposeGoalsSingleRetrySucceeds(t *testing.T) {
	ts := guardTaskStore(t)
	prov := &scriptedDecomposerProvider{
		turns: [][]llm.StreamEvent{
			plainTextTurn(`set_goals({"goals":[{"text":"Identify SQLi on /login"}]})`),
			toolCallTurn("tc_1", "set_goals", `{"goals":[{"text":"Identify SQLi on /login","vulnclass":"SQLi"}]}`),
			plainTextTurn("Goals submitted."),
		},
	}

	got, err := DecomposeGoals(t.Context(), prov, t.TempDir(), "Test /login for SQLi", "scope: lab.local", nil, ts, 0, nil)
	if err != nil {
		t.Fatalf("expected single retry to succeed, got err=%v", err)
	}
	if len(got) != 1 || got[0].Text != "Identify SQLi on /login" || got[0].VulnClass != "SQLi" {
		t.Fatalf("unexpected goals: %+v", got)
	}
	// Turn 1: plain text; Turn 2: retry tool call; Turn 3: post-tool completion.
	if prov.calls() != 3 {
		t.Fatalf("expected 3 provider turns (plain text, retry tool_use, final), got %d", prov.calls())
	}
	nodes, lerr := ts.ListByKind(db.KindGoal, 100)
	if lerr != nil {
		t.Fatal(lerr)
	}
	if len(nodes) != 1 {
		t.Fatalf("expected 1 persisted goal node, got %d", len(nodes))
	}
}

func TestDecomposeGoalsValidStructuredToolCallAccepted(t *testing.T) {
	ts := guardTaskStore(t)
	prov := &scriptedDecomposerProvider{
		turns: [][]llm.StreamEvent{
			toolCallTurn("tc_1", "set_goals", `{"goals":[{"text":"Confirm auth bypass on admin panel","vulnclass":"AuthBypass"},{"text":"Verify IDOR on /api/users","vulnclass":"IDOR"}]}`),
			plainTextTurn("Done."),
		},
	}

	got, err := DecomposeGoals(t.Context(), prov, t.TempDir(), "Audit admin panel and /api/users", "", nil, ts, 0, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 goals, got %+v", got)
	}
	// Only 2 turns (tool_use + final end_turn) — no retry was needed.
	if prov.calls() != 2 {
		t.Fatalf("expected 2 turns with no retry, got %d", prov.calls())
	}
	// A multi-turn session: the static system prompt (with the tools before it)
	// must carry a cache breakpoint, or every turn resends it uncached.
	for i, req := range prov.reqs {
		if req.DynamicBoundary < 1 {
			t.Fatalf("request %d: DynamicBoundary=%d, want the system prompt cached", i, req.DynamicBoundary)
		}
	}
}

func TestDecomposeGoalsRejectsEmptyTaskGoalAndEmptyToolArgs(t *testing.T) {
	ts := guardTaskStore(t)
	prov := &scriptedDecomposerProvider{
		turns: [][]llm.StreamEvent{
			toolCallTurn("tc_1", "set_goals", `{"goals":[{"text":"   "}]}`),
			plainTextTurn("ok"),
			toolCallTurn("tc_2", "set_goals", `{"goals":[{"text":""}]}`),
			plainTextTurn("ok"),
		},
	}

	if got, err := DecomposeGoals(t.Context(), prov, t.TempDir(), "   ", "desc", nil, ts, 0, nil); !errors.Is(err, ErrGoalDecompositionEmptyInput) || len(got) != 0 {
		t.Fatalf("empty goalText: got goals=%+v err=%v", got, err)
	}
	if prov.calls() != 0 {
		t.Fatalf("empty goalText must not call LLM, got %d calls", prov.calls())
	}

	if got, err := DecomposeGoals(t.Context(), prov, t.TempDir(), "Real task goal", "", nil, ts, 0, nil); !errors.Is(err, ErrGoalDecompositionContract) || len(got) != 0 {
		t.Fatalf("blank tool args: expected ErrGoalDecompositionContract, got goals=%+v err=%v", got, err)
	}
	nodes, err := ts.ListByKind(db.KindGoal, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 0 {
		t.Fatalf("blank tool args must not materialize empty goal nodes, got %d", len(nodes))
	}
}

func TestPlannerRefusesEmptyContextAndOverviewOmitsEmptyFields(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("", "", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := d.Exploration(task.ExplorationID)

	// Even if a blank goal node exists in the graph, overview must drop it and
	// omit empty task description/goal, and Planner.Plan must refuse to plan.
	if _, err := ts.AddNode(db.KindGoal, map[string]any{"text": "   "}, 0, "open", "system", nil); err != nil {
		t.Fatal(err)
	}

	tsx := NewToolSet(ts, "planner")
	overview := tsx.graphOverviewData()
	if goals, _ := overview["goals"].([]map[string]any); len(goals) != 0 {
		t.Fatalf("graphOverviewData materialized empty goals: %+v", goals)
	}
	if _, hasTask := overview["task"]; hasTask {
		t.Fatalf("graphOverviewData materialized empty task block: %+v", overview["task"])
	}

	prov := &scriptedDecomposerProvider{
		turns: [][]llm.StreamEvent{plainTextTurn("should not run")},
	}
	planner := NewPlanner(prov, "test-model", t.TempDir(), nil, 0, 2)

	var logBuf bytes.Buffer
	prevOut := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(prevOut) })

	if _, _, err := planner.Plan(t.Context(), task.ID, nil, nil, "", nil, nil, nil); !errors.Is(err, ErrPlannerEmptyContext) {
		t.Fatalf("nil store: expected ErrPlannerEmptyContext, got %v", err)
	}
	if _, _, err := planner.Plan(t.Context(), task.ID, nil, ts, "   ", nil, nil, nil); !errors.Is(err, ErrPlannerEmptyContext) {
		t.Fatalf("empty context: expected ErrPlannerEmptyContext, got %v", err)
	}
	if prov.calls() != 0 {
		t.Fatalf("planner must not call LLM on empty context, got %d calls", prov.calls())
	}
	if !strings.Contains(logBuf.String(), "refusing to plan on empty context") {
		t.Fatalf("expected clear refusal log, got: %q", logBuf.String())
	}

	// Verify graphOverviewData includes non-empty goal and task fields normally.
	if _, err := ts.AddNode(db.KindGoal, map[string]any{"text": "Audit /admin"}, 0, "open", "goals", nil); err != nil {
		t.Fatal(err)
	}
	overview = tsx.graphOverviewData()
	goals, _ := overview["goals"].([]map[string]any)
	if len(goals) != 1 || goals[0]["text"] != "Audit /admin" {
		t.Fatalf("expected 1 non-empty goal in overview, got %+v", overview["goals"])
	}
	// Existing executable work makes this a valid no-dispatch planning round.
	if _, err := ts.AddIntent(map[string]any{"summary": "Audit the fixture admin endpoint"}, 0, nil, "fixture"); err != nil {
		t.Fatal(err)
	}
	// With a valid goal node present, Planner.Plan proceeds even if the explicit
	// goal arg was empty.
	if _, _, err := planner.Plan(t.Context(), task.ID, nil, ts, "", nil, nil, nil); err != nil {
		t.Fatalf("planner with valid goal node should proceed, got err=%v", err)
	}
	if prov.calls() != 1 {
		t.Fatalf("expected 1 LLM call when context is valid, got %d", prov.calls())
	}
}
func TestDecomposeGoalsNoProviderReturnsSentinel(t *testing.T) {
	ts := guardTaskStore(t)
	got, err := DecomposeGoals(t.Context(), nil, t.TempDir(), "Audit target", "desc", nil, ts, 0, nil)
	if !errors.Is(err, ErrGoalDecompositionNoProvider) {
		t.Fatalf("expected ErrGoalDecompositionNoProvider, got goals=%+v err=%v", got, err)
	}
	if errors.Is(err, ErrGoalDecompositionContract) {
		t.Fatalf("no-provider error must not match ErrGoalDecompositionContract: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected no goals returned, got %+v", got)
	}
}

func refusalTurn(stop string) []llm.StreamEvent {
	return []llm.StreamEvent{
		{Type: llm.SEMessageStart},
		{Type: llm.SEMessageDelta, StopReason: stop},
		{Type: llm.SEMessageStop},
	}
}

func TestDecomposeGoalsProviderRefusalSkipsRetry(t *testing.T) {
	for _, stop := range []string{"refusal", "content_filter"} {
		t.Run(stop, func(t *testing.T) {
			ts := guardTaskStore(t)
			prov := &scriptedDecomposerProvider{
				turns: [][]llm.StreamEvent{refusalTurn(stop), plainTextTurn("should never be reached")},
			}
			got, err := DecomposeGoals(t.Context(), prov, t.TempDir(), "Full assessment of lab.local", "", nil, ts, 0, nil)
			if !errors.Is(err, ErrGoalDecompositionRefused) {
				t.Fatalf("expected ErrGoalDecompositionRefused, got goals=%+v err=%v", got, err)
			}
			if errors.Is(err, ErrGoalDecompositionContract) {
				t.Fatalf("a refusal must not be reported as a tool-call contract failure: %v", err)
			}
			if !strings.Contains(err.Error(), "stop_reason "+stop) {
				t.Fatalf("error does not name the stop reason: %v", err)
			}
			if prov.calls() != 1 {
				t.Fatalf("expected 1 LLM call (no strict retry after a refusal), got %d", prov.calls())
			}
		})
	}
}

func TestDecomposeGoalsRefusalOnStrictRetry(t *testing.T) {
	ts := guardTaskStore(t)
	prov := &scriptedDecomposerProvider{
		turns: [][]llm.StreamEvent{
			plainTextTurn("I will think about it."),
			refusalTurn("refusal"),
		},
	}
	_, err := DecomposeGoals(t.Context(), prov, t.TempDir(), "Full assessment of lab.local", "", nil, ts, 0, nil)
	if !errors.Is(err, ErrGoalDecompositionRefused) {
		t.Fatalf("expected ErrGoalDecompositionRefused on the strict retry, got %v", err)
	}
	if prov.calls() != 2 {
		t.Fatalf("expected 2 LLM calls, got %d", prov.calls())
	}
}

// Goals that set_goals stored before a refusal are kept, whether the refusal
// comes as a stop reason or as an error, and nothing is sent again.
func TestDecomposeGoalsKeepsGoalsStoredBeforeRefusal(t *testing.T) {
	rejection := errors.New(`openai: status 400: {"error":{"code":"content_policy_violation"}}`)
	outage := errors.New("openai: status 400: bad request")
	stored := toolCallTurn("t1", "set_goals", `{"goals":[{"text":"Map the login flow"}]}`)
	for _, tc := range []struct {
		name  string
		turns [][]llm.StreamEvent
		err   error
		want  error
		calls int
	}{
		{"stop reason", [][]llm.StreamEvent{stored, refusalTurn("refusal")}, nil, nil, 2},
		{"error", [][]llm.StreamEvent{stored}, rejection, nil, 2},
		{"error on the strict retry", [][]llm.StreamEvent{plainTextTurn("Sure."), stored}, rejection, nil, 3},
		{"other error", [][]llm.StreamEvent{stored}, outage, outage, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prov := &scriptedDecomposerProvider{turns: tc.turns, err: tc.err}
			got, err := DecomposeGoals(t.Context(), prov, t.TempDir(), "Full assessment of app.example.com", "", nil, guardTaskStore(t), 0, nil)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if tc.want == nil && (len(got) != 1 || got[0].Text != "Map the login flow") {
				t.Fatalf("goals = %+v, want the stored one", got)
			}
			if prov.calls() != tc.calls {
				t.Errorf("%d LLM calls, want %d", prov.calls(), tc.calls)
			}
		})
	}
}

func TestDecomposeGoalsEmptyReplyNamesStopReason(t *testing.T) {
	ts := guardTaskStore(t)
	prov := &scriptedDecomposerProvider{
		turns: [][]llm.StreamEvent{refusalTurn("end_turn")},
	}
	_, err := DecomposeGoals(t.Context(), prov, t.TempDir(), "Full assessment of lab.local", "", nil, ts, 0, nil)
	if !errors.Is(err, ErrGoalDecompositionContract) {
		t.Fatalf("expected ErrGoalDecompositionContract for an empty end_turn reply, got %v", err)
	}
	if !strings.Contains(err.Error(), "stop_reason end_turn") {
		t.Fatalf("error does not name the last stop reason: %v", err)
	}
}

func TestStopObservingProviderKeepsLastStop(t *testing.T) {
	inner := &scriptedDecomposerProvider{turns: [][]llm.StreamEvent{toolCallTurn("t1", "x", "{}"), refusalTurn("refusal")}}
	p := &stopObservingProvider{Provider: inner}
	for range p.Stream(t.Context(), llm.CompletionRequest{}) {
	}
	if p.Last() != "tool_use" {
		t.Fatalf("Last() = %q after a tool_use turn", p.Last())
	}
	if _, stop, _, err := p.Complete(t.Context(), llm.CompletionRequest{}); err != nil || stop != "refusal" || p.Last() != "refusal" {
		t.Fatalf("Complete stop=%q last=%q err=%v", stop, p.Last(), err)
	}
}

// Logs, errors and activities show only known stop reasons and none of the
// provider's own text; the typed cause stays reachable.
func TestDecomposeGoalsHidesProviderText(t *testing.T) {
	const private = "private provider text"
	rejection := errors.New(`openai: status 400: {"error":{"code":"content_policy_violation","message":"` + private + `"}}`)
	for _, tc := range []struct {
		name  string
		turns [][]llm.StreamEvent
		err   error
		want  error
		text  string
		calls int
	}{
		{"unknown stop reason, empty reply", [][]llm.StreamEvent{refusalTurn(private)}, nil, ErrGoalDecompositionContract, "stop_reason other", 2},
		{"unknown stop reason, plain text", [][]llm.StreamEvent{{{Type: llm.SETextDelta, Text: "Sure."}, {Type: llm.SEMessageDelta, StopReason: private}}}, nil, ErrGoalDecompositionContract, "stop_reason other", 2},
		{"no stop reason", [][]llm.StreamEvent{refusalTurn("")}, nil, ErrGoalDecompositionContract, "stop_reason none", 2},
		{"refusal as an error", nil, rejection, ErrGoalDecompositionRefused, "refused by the provider", 1},
		{"refusal as an error on the strict retry", [][]llm.StreamEvent{plainTextTurn("Sure.")}, rejection, ErrGoalDecompositionRefused, "refused by the provider", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			prev := log.Writer()
			log.SetOutput(&logs)
			defer log.SetOutput(prev)
			failed := 0
			emit := func(r db.Activity) {
				if strings.Contains(r.Summary+r.Detail+string(r.Metadata), private) {
					t.Errorf("activity shows the text of the provider: %q / %q", r.Summary, r.Detail)
				}
				if r.Kind == "result" && r.IsError && strings.Contains(r.Summary, "refused by the provider") {
					failed++
				}
			}
			prov := &scriptedDecomposerProvider{turns: tc.turns, err: tc.err}
			_, err := DecomposeGoals(t.Context(), prov, t.TempDir(), "Full assessment of app.example.com", "", nil, guardTaskStore(t), 0, emit)
			if !errors.Is(err, tc.want) || (tc.err != nil && !errors.Is(err, tc.err)) {
				t.Fatalf("err = %v, want it to wrap %v and %v", err, tc.want, tc.err)
			}
			if !strings.Contains(err.Error(), tc.text) || strings.Contains(err.Error(), private) {
				t.Errorf("error text: %v", err)
			}
			if strings.Contains(logs.String(), private) {
				t.Errorf("log shows the text of the provider: %s", logs.String())
			}
			if (failed == 1) != (tc.err != nil) {
				t.Errorf("%d activities report the refusal", failed)
			}
			if prov.calls() != tc.calls {
				t.Errorf("%d LLM calls, want %d", prov.calls(), tc.calls)
			}
		})
	}
}
