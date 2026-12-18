package agent

import (
	"context"
	"errors"
	"iter"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

// paidMember stands in for an API-key profile behind a claude-oauth profile in
// a failover chain: any call that reaches it is money the owner did not want
// spent.
type paidMember struct{ calls atomic.Int32 }

func (m *paidMember) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		m.calls.Add(1)
		for _, ev := range []llm.StreamEvent{{Type: llm.SEMessageStart}, {Type: llm.SETextDelta, Text: "paid"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}, {Type: llm.SEMessageStop}} {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (m *paidMember) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	m.calls.Add(1)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("paid")}}, "end_turn", llm.Usage{}, nil
}

func claudeFailoverPool(t *testing.T) (*llmpool.Pool, *llmpool.Registry, *paidMember, string) {
	t.Helper()
	h, logPath := newFakeBridgeHost(t, time.Hour)
	p := newFakeBridgeProvider(t, h)
	paid := &paidMember{}
	reg := llmpool.NewRegistry(nil, nil)
	pool := llmpool.New([]*llmpool.Member{
		{ID: 1, Name: "subscription", Format: string(FormatClaudeOAuth), Rank: llmpool.RankActive, Prov: p},
		{ID: 2, Name: "api-key", Format: "anthropic", Rank: 0, Prov: paid},
	}, reg)
	return pool, reg, paid, logPath
}

// A local bridge failure (no HTTP status) used to look like a transport error
// to llmpool: the request moved to the next profile and the subscription
// profile's breaker counted a failure. It must stay on the subscription: one
// local rebuild, then the error surfaces without touching the chain.
func TestClaudeBridgeLocalFailureDoesNotFailOver(t *testing.T) {
	for _, kind := range []string{"desync", "session_ended", "stream_restarted", "unstreamed", "unknown"} {
		t.Run(kind, func(t *testing.T) {
			pool, reg, paid, logPath := claudeFailoverPool(t)
			ctx := transcript.WithSessionID(context.Background(), "exp1-worker-local-"+kind)
			req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("localfail:" + kind)}, Tools: []llm.ToolSchema{bridgeLookupTool}}
			_, _, _, err := bridgeCall(ctx, pool, req)
			if err == nil || errors.Is(err, llmpool.ErrExhausted) || !strings.Contains(err.Error(), kind) {
				t.Fatalf("err %v", err)
			}
			if n := paid.calls.Load(); n != 0 {
				t.Fatalf("the paid profile was called %d times", n)
			}
			if st := reg.Get(1); st.Fails != 0 || st.Trips != 0 || st.Open() {
				t.Fatalf("the subscription profile's breaker moved: %+v", st)
			}
			if opens := strings.Count(commandTypes(fakeBridgeCommands(t, logPath)), "open"); opens != 2 {
				t.Fatalf("want one local rebuild (2 opens), got %d", opens)
			}
		})
	}
}

// The sidecar process dying under a call is the same class of failure.
func TestClaudeBridgeSidecarExitDoesNotFailOver(t *testing.T) {
	pool, reg, paid, _ := claudeFailoverPool(t)
	ctx := transcript.WithSessionID(context.Background(), "exp1-worker-exit")
	_, _, _, err := bridgeCall(ctx, pool, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("crash")}, Tools: []llm.ToolSchema{bridgeLookupTool}})
	if err == nil || !errors.Is(err, errBridgeExited) {
		t.Fatalf("err %v", err)
	}
	if paid.calls.Load() != 0 || reg.Get(1).Fails != 0 {
		t.Fatalf("paid calls %d, breaker %+v", paid.calls.Load(), reg.Get(1))
	}
}

// A local failure on a fresh session is retried once in place when nothing
// reached the caller, so the caller never sees it.
func TestClaudeBridgeLocalFailureRetriedOnce(t *testing.T) {
	h, logPath := newFakeBridgeHost(t, time.Hour)
	p := newFakeBridgeProvider(t, h)
	ctx := transcript.WithSessionID(context.Background(), "exp1-worker-flaky")
	msg, _, _, err := bridgeCall(ctx, p, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("flaky:desync")}, Tools: []llm.ToolSchema{bridgeLookupTool}})
	if err != nil || msg.Text() != "recovered" {
		t.Fatalf("%q %v", msg.Text(), err)
	}
	if got := commandTypes(fakeBridgeCommands(t, logPath)); got != "open,open" {
		t.Fatalf("commands %s", got)
	}
}
