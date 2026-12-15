package agent

import (
	"context"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// noaCompactor preserves NOA's context view and repairs the projected message
// order before a provider sees it.
//
// NOA can replace part of a multi-block assistant message with a summary user
// message. Reassembly then emits that summary before the tool-result user
// message, and the Anthropic adapter merges the two adjacent user messages into
// [text, tool_result]. Anthropic rejects that shape because tool_result blocks
// must come first in the message immediately following tool_use. Reordering the
// consecutive user messages (and tool_result blocks inside a user message) keeps
// the tool_result blocks first without changing the compressed content.
type noaCompactor struct {
	harness.Compactor
	view func(context.Context, []llm.Message) []llm.Message
}

func (c *noaCompactor) View(ctx context.Context, msgs []llm.Message) []llm.Message {
	if c == nil || c.view == nil {
		return msgs
	}
	return orderNoaToolResults(c.view(ctx, msgs))
}

// wrapNoaToolOrder installs the projection repair after noaadapter.Enable. It
// only wraps compactors that already implement harness.ContextView, so NOA's
// optional view path is the only behavior touched.
func wrapNoaToolOrder(opts *agentcore.Options) {
	if opts == nil || opts.Compactor == nil {
		return
	}
	cv, ok := opts.Compactor.(harness.ContextView)
	if !ok {
		return
	}
	opts.Compactor = &noaCompactor{Compactor: opts.Compactor, view: cv.View}
}

// orderNoaToolResults places tool_result messages before text-only user messages
// in the consecutive user run immediately after an assistant tool_use message,
// and places tool_result blocks before other blocks inside those messages. It
// returns a new slice and does not mutate the input messages' content.
func orderNoaToolResults(msgs []llm.Message) []llm.Message {
	out := append([]llm.Message(nil), msgs...)
	for i := 0; i < len(out); i++ {
		if out[i].Role != llm.RoleAssistant || !hasToolUse(out[i]) {
			continue
		}
		start := i + 1
		if start >= len(out) || out[start].Role != llm.RoleUser {
			continue
		}
		end := start
		for end < len(out) && out[end].Role == llm.RoleUser {
			end++
		}

		results := make([]llm.Message, 0, end-start)
		others := make([]llm.Message, 0, end-start)
		for _, m := range out[start:end] {
			if hasToolResult(m) {
				results = append(results, toolResultsFirst(m))
			} else {
				others = append(others, m)
			}
		}
		for idx, m := range results {
			out[start+idx] = m
		}
		for idx, m := range others {
			out[start+len(results)+idx] = m
		}
	}
	return out
}

func hasToolUse(m llm.Message) bool {
	for _, b := range m.Content {
		if b.Type == llm.BlockToolUse {
			return true
		}
	}
	return false
}

func hasToolResult(m llm.Message) bool {
	for _, b := range m.Content {
		if b.Type == llm.BlockToolResult {
			return true
		}
	}
	return false
}

// toolResultsFirst returns a copy of m with tool_result blocks first and the
// other blocks after, preserving their relative order. Content that is already
// ordered is returned unchanged.
func toolResultsFirst(m llm.Message) llm.Message {
	ordered := true
	seenOther := false
	for _, b := range m.Content {
		if b.Type == llm.BlockToolResult {
			if seenOther {
				ordered = false
				break
			}
		} else {
			seenOther = true
		}
	}
	if ordered {
		return m
	}
	content := make([]llm.ContentBlock, 0, len(m.Content))
	for _, b := range m.Content {
		if b.Type == llm.BlockToolResult {
			content = append(content, b)
		}
	}
	for _, b := range m.Content {
		if b.Type != llm.BlockToolResult {
			content = append(content, b)
		}
	}
	m.Content = content
	return m
}
