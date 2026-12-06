package agent

import (
	"context"
	"errors"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// Onda 3.1 oracle harness (AC da spec): synthetic graphs + a stub provider
// returning scripted verdicts; OraclePass must carry the rendered graph state
// into the prompt and parse the strict JSON verdict back out.

type oracleStub struct {
	calls     int
	lastReq   llm.CompletionRequest
	verdictFn func(req llm.CompletionRequest) string
	err       error
}

func (p *oracleStub) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (p *oracleStub) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	p.lastReq = req
	if p.err != nil {
		return llm.Message{}, "", llm.Usage{}, p.err
	}
	text := ""
	if p.verdictFn != nil {
		text = p.verdictFn(req)
	}
	acc := llm.NewAccumulator()
	acc.Add(llm.StreamEvent{Type: llm.SEMessageStart})
	acc.Add(llm.StreamEvent{Type: llm.SETextDelta, Text: text})
	acc.Add(llm.StreamEvent{Type: llm.SEMessageDelta})
	return acc.Message(), "", llm.Usage{}, nil
}

func newOraclePlanner(stub *oracleStub) *Planner {
	return NewPlanner(stub, "test-model-oracle", "", nil, 0, 3)
}

// allMetGraph plants one goal already proved (state=met) — the synthetic
// "everything closed" end state.
func allMetGraph(t *testing.T) *db.ExplorationStore {
	t.Helper()
	st := testDB(t).Exploration(mustCreateExploration(t))
	gid, err := st.AddGoal(map[string]any{"text": "money-path closed g1", "summary": "money-path closed g1"}, "seed")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetNodeState(gid, "met"); err != nil {
		t.Fatal(err)
	}
	return st
}

func openGoalGraph(t *testing.T) *db.ExplorationStore {
	t.Helper()
	st := testDB(t).Exploration(mustCreateExploration(t))
	if _, err := st.AddGoal(map[string]any{"text": "open direction g2", "summary": "open direction g2"}, "seed"); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestOraclePassCarriesGraphStateAndParsesMet(t *testing.T) {
	st := allMetGraph(t)
	stub := &oracleStub{verdictFn: func(llm.CompletionRequest) string {
		return `{"met":true,"reason":"goal g1 proved by bound finding"}`
	}}
	v, err := newOraclePlanner(stub).OraclePass(t.Context(), st)
	if err != nil {
		t.Fatalf("OraclePass: %v", err)
	}
	if !v.Met || v.Reason == "" {
		t.Fatalf("verdict = %+v, want met with reason", v)
	}
	if stub.calls != 1 {
		t.Fatalf("calls = %d, want exactly 1", stub.calls)
	}
	sys := strings.Join(stub.lastReq.System, "\n")
	if !strings.Contains(strings.ToUpper(sys), "ORACLE") {
		t.Fatalf("system prompt must identify the reason oracle, got: %.200s", sys)
	}
	userMsgs := ""
	for _, m := range stub.lastReq.Messages {
		userMsgs += m.Text()
	}
	if !strings.Contains(userMsgs, "money-path closed g1") {
		t.Fatalf("oracle input must carry the rendered graph state (goal summaries), got: %.300s", userMsgs)
	}
}

func TestOraclePassNotMetVerdict(t *testing.T) {
	st := openGoalGraph(t)
	stub := &oracleStub{verdictFn: func(req llm.CompletionRequest) string {
		// Routed by graph state (AC): the open goal visible in the prompt is
		// exactly what makes this synthetic case a deny.
		for _, m := range req.Messages {
			if strings.Contains(m.Text(), "open direction g2") {
				return `{"met":false,"reason":"g2 still open, frontier not exhausted"}`
			}
		}
		return `{"met":true,"reason":"unreachable"}`
	}}
	v, err := newOraclePlanner(stub).OraclePass(t.Context(), st)
	if err != nil {
		t.Fatalf("OraclePass: %v", err)
	}
	if v.Met {
		t.Fatalf("verdict = %+v, want not-met for the open-goal graph", v)
	}
	if !strings.Contains(v.Reason, "g2") {
		t.Fatalf("reason should cite the open goal, got %q", v.Reason)
	}
}

func TestOraclePassMalformedVerdictIsError(t *testing.T) {
	st := allMetGraph(t)
	stub := &oracleStub{verdictFn: func(llm.CompletionRequest) string {
		return "Looks done to me!"
	}}
	if _, err := newOraclePlanner(stub).OraclePass(t.Context(), st); err == nil {
		t.Fatal("malformed verdict must surface an error, not a silent accept")
	}
}

func TestOraclePassProviderErrorPropagates(t *testing.T) {
	st := allMetGraph(t)
	stub := &oracleStub{err: errors.New("provider down")}
	if _, err := newOraclePlanner(stub).OraclePass(t.Context(), st); err == nil || !strings.Contains(err.Error(), "provider down") {
		t.Fatalf("err = %v, want propagated provider error", err)
	}
}
