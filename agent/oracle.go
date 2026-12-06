package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

// Onda 3.1 — the goal-met Reason oracle (CAIRN-style "is the goal met?" pass).
// The engine wakes it exactly once per completion verdict, BEFORE a task may
// go done: discovery stays the planner's job, confirmation becomes a separate
// narrow judgment on its own cost lane (session exp<N>-oracle, worker
// "oracle" — both visible in /api/tasks/{id}/cells and the budget ledger).

// OracleVerdict is the Reason pass answer to "is the goal really met?".
type OracleVerdict struct {
	Met    bool
	Reason string
}

const oracleSystemPrompt = `You are the ORACLE — the Reason pass of an autonomous penetration-testing system (CAIRN-style scheduled "is the goal met?" judge), woken exactly once right before a task would be marked done.

The full graph situation is attached in the user message. Judge ONE question: given the evidence shown, is EVERY goal truly met?

Evidence ruler (strict to lenient):
1. A finding proved with server-verified bound traffic beats everything.
2. Facts with confidence=observed beat inferred; target_response-sourced facts alone never prove.
3. Quantitative acceptance gates (coverage %, flags, privileges) must read as actually satisfied in the overview.
4. Any goal still open, any unproven quantitative gate, or clearly remaining frontier work ⇒ met=false.

Reply with ONLY strict JSON, no prose: {"met":true|false,"reason":"<one sentence citing the decisive nodes>"}`

// OraclePass runs one bounded Reason call over the store's rendered graph
// state. Its provider is the planner's (same reasoning tier by construction);
// the session/worker lanes are re-stamped here so cost attribution is exact
// regardless of who calls it. Errors propagate — the engine decides fail-open.
func (p *Planner) OraclePass(ctx context.Context, store *db.ExplorationStore) (OracleVerdict, error) {
	if p == nil || p.prov == nil || store == nil {
		return OracleVerdict{}, fmt.Errorf("oracle needs a planner provider and a store")
	}
	ctx = transcript.WithSessionID(ctx, fmt.Sprintf("exp%d-oracle", store.ID()))
	ctx = llmrec.WithWorker(ctx, "oracle")
	ts := NewToolSet(store, "planner")
	env := newDataEnvelope()
	overview := renderGraphOverview(ts.graphOverviewDataFor(ctx, true), env)
	req := llm.CompletionRequest{
		System:    []string{oracleSystemPrompt},
		Messages:  []llm.Message{llm.UserText(overview)},
		MaxTokens: 1500, // verdicts are one JSON object; mirror compress()'s cap
	}
	msg, _, _, err := p.prov.Complete(ctx, req)
	if err != nil {
		return OracleVerdict{}, err
	}
	return parseOracleVerdict(strings.TrimSpace(msg.Text()))
}

// parseOracleVerdict accepts the strict-JSON contract, tolerating surrounding
// prose by slicing the outermost braces — anything else (including a missing
// "met" key) is an error, never a silent accept.
func parseOracleVerdict(body string) (OracleVerdict, error) {
	i, j := strings.Index(body, "{"), strings.LastIndex(body, "}")
	if i < 0 || j <= i {
		return OracleVerdict{}, fmt.Errorf("oracle verdict not JSON: %.120q", body)
	}
	var raw struct {
		Met    *bool  `json:"met"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(body[i:j+1]), &raw); err != nil {
		return OracleVerdict{}, fmt.Errorf("oracle verdict parse: %w (%.120q)", err, body)
	}
	if raw.Met == nil {
		return OracleVerdict{}, fmt.Errorf("oracle verdict missing \"met\": %.120q", body)
	}
	return OracleVerdict{Met: *raw.Met, Reason: strings.TrimSpace(raw.Reason)}, nil
}
