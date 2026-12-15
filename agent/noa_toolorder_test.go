package agent

import (
	"context"
	"testing"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/noaadapter"
)

func brokenNoaProjection() []llm.Message {
	return []llm.Message{
		llm.UserText("task"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			llm.TextBlock("starting"),
			{Type: llm.BlockToolUse, ID: "call_1", Name: "node_detail"},
			{Type: llm.BlockToolUse, ID: "call_2", Name: "Bash"},
		}},
		llm.UserText("[noa summary] older work"),
		{Role: llm.RoleUser, Content: []llm.ContentBlock{
			llm.ToolResultText("call_1", "result 1", false),
			llm.ToolResultText("call_2", "result 2", false),
		}},
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}},
	}
}

func TestOrderNoaToolResultsMovesSummaryAfterToolResults(t *testing.T) {
	in := brokenNoaProjection()
	got := orderNoaToolResults(in)

	if len(got) != len(in) {
		t.Fatalf("message count changed: got %d want %d", len(got), len(in))
	}
	if got[2].Role != llm.RoleUser || !hasToolResult(got[2]) {
		t.Fatalf("user message after tool_use is not the tool result: %+v", got[2])
	}
	if got[2].Content[0].Type != llm.BlockToolResult || got[2].Content[0].ToolUseID != "call_1" {
		t.Fatalf("tool results not first: %+v", got[2].Content)
	}
	if got[3].Text() != "[noa summary] older work" {
		t.Fatalf("summary message was not preserved after the tool result: %+v", got[3])
	}
	if in[2].Text() != "[noa summary] older work" {
		t.Fatalf("input slice/message was mutated: %+v", in[2])
	}
}

func TestOrderNoaToolResultsFixesMixedUserMessage(t *testing.T) {
	in := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			{Type: llm.BlockToolUse, ID: "call_1", Name: "node_detail"},
		}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{
			llm.TextBlock("summary first"),
			llm.ToolResultText("call_1", "ok", false),
			llm.TextBlock("more text"),
		}},
	}
	got := orderNoaToolResults(in)
	blocks := got[1].Content
	if len(blocks) != 3 {
		t.Fatalf("content block count = %d, want 3", len(blocks))
	}
	if blocks[0].Type != llm.BlockToolResult || blocks[0].ToolUseID != "call_1" {
		t.Fatalf("tool_result block not first: %+v", blocks)
	}
	if blocks[1].Text != "summary first" || blocks[2].Text != "more text" {
		t.Fatalf("non-result block order changed: %+v", blocks)
	}
}

func TestOrderNoaToolResultsLeavesValidOrderAlone(t *testing.T) {
	in := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			{Type: llm.BlockToolUse, ID: "call_1", Name: "node_detail"},
		}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{
			llm.ToolResultText("call_1", "ok", false),
		}},
	}
	got := orderNoaToolResults(in)
	if got[1].Content[0].Type != llm.BlockToolResult || got[1].Content[0].ToolUseID != "call_1" {
		t.Fatalf("valid order changed: %+v", got[1])
	}
}

type toolOrderTestCompactor struct {
	preCalls int
	viewed   []llm.Message
}

func (c *toolOrderTestCompactor) Pre(_ context.Context, msgs []llm.Message, _ int) []llm.Message {
	c.preCalls++
	return msgs
}
func (c *toolOrderTestCompactor) Reactive(_ context.Context, msgs []llm.Message) ([]llm.Message, bool) {
	return msgs, false
}
func (c *toolOrderTestCompactor) IsOverflow(error) bool { return false }
func (c *toolOrderTestCompactor) View(_ context.Context, msgs []llm.Message) []llm.Message {
	c.viewed = msgs
	return msgs
}

func TestEnableNoaWrapsContextViewWithToolResultOrder(t *testing.T) {
	base := &toolOrderTestCompactor{}
	withNoaEnable(t, func(opts *agentcore.Options, _ noaadapter.Options) error {
		opts.Compactor = base
		return nil
	})
	opts := &agentcore.Options{Provider: &countingProvider{}}
	enableNoa(opts, func() bool { return true }, t.TempDir(), "tool-order", nil)

	cv, ok := opts.Compactor.(harness.ContextView)
	if !ok {
		t.Fatalf("wrapped compactor %T does not implement harness.ContextView", opts.Compactor)
	}
	got := cv.View(context.Background(), brokenNoaProjection())
	if got[2].Role != llm.RoleUser || !hasToolResult(got[2]) {
		t.Fatalf("View did not repair tool_result ordering: %+v", got)
	}
	opts.Compactor.Pre(context.Background(), nil, 0)
	if base.preCalls != 1 {
		t.Fatalf("Pre was not delegated: calls=%d", base.preCalls)
	}
}
