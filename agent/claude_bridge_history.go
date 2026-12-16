package agent

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/norma/llm"
)

// History handling for the claude-oauth bridge. norma resends the whole
// conversation on every call; the Claude Code session behind the bridge keeps
// its own. The two are compared through per-message digests of a normalized
// form, and a session that no longer matches is rebuilt from a textual
// rendering of the host history.

// normalizeBridgeHistory is the history as the bridge compares and replays it:
// thinking and boundary blocks dropped (signed thinking cannot be replayed into
// a new session, and Anthropic only replays it when thinking is on), empty
// text dropped, empty messages dropped, adjacent same-role messages merged, as
// the Messages API itself requires.
func normalizeBridgeHistory(msgs []llm.Message) []llm.Message {
	out := make([]llm.Message, 0, len(msgs))
	for _, m := range msgs {
		var blocks []llm.ContentBlock
		for _, b := range m.Content {
			switch b.Type {
			case llm.BlockThinking, llm.BlockRedactedThinking, llm.BlockCompactBoundary:
				continue
			case llm.BlockText:
				if b.Text == "" {
					continue
				}
			}
			blocks = append(blocks, b)
		}
		if len(blocks) == 0 {
			continue
		}
		if n := len(out); n > 0 && out[n-1].Role == m.Role {
			merged := make([]llm.ContentBlock, 0, len(out[n-1].Content)+len(blocks))
			merged = append(merged, out[n-1].Content...)
			out[n-1].Content = append(merged, blocks...)
			continue
		}
		out = append(out, llm.Message{Role: m.Role, Content: blocks})
	}
	return out
}

// bridgeMessageDigest identifies a normalized message by content: adjacent text
// blocks are joined (norma's accumulator joins streamed text the same way) and
// tool inputs compared as canonical JSON, so the assistant reply the bridge
// streamed and the copy norma recorded from those events digest alike.
func bridgeMessageDigest(m llm.Message) string {
	type block struct {
		T  string `json:"t"`
		X  string `json:"x,omitempty"`
		ID string `json:"id,omitempty"`
		N  string `json:"n,omitempty"`
		I  string `json:"i,omitempty"`
		E  bool   `json:"e,omitempty"`
		C  string `json:"c,omitempty"`
	}
	var blocks []block
	for _, b := range m.Content {
		switch b.Type {
		case llm.BlockText:
			if n := len(blocks); n > 0 && blocks[n-1].T == "text" {
				blocks[n-1].X += b.Text
				continue
			}
			blocks = append(blocks, block{T: "text", X: b.Text})
		case llm.BlockToolUse:
			blocks = append(blocks, block{T: "tool_use", ID: b.ID, N: b.Name, I: bridgeToolInput(b.Input)})
		case llm.BlockToolResult:
			blocks = append(blocks, block{T: "tool_result", ID: b.ToolUseID, E: b.IsError, C: toolResultText(b)})
		default:
			raw, _ := json.Marshal(b)
			blocks = append(blocks, block{T: string(b.Type), X: string(raw)})
		}
	}
	raw, _ := json.Marshal(struct {
		R llm.Role `json:"r"`
		B []block  `json:"b"`
	}{m.Role, blocks})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func bridgeHistoryDigests(hist []llm.Message) []string {
	out := make([]string, len(hist))
	for i, m := range hist {
		out[i] = bridgeMessageDigest(m)
	}
	return out
}

// bridgeToolInput re-encodes a tool input with sorted keys and no
// insignificant whitespace; numbers keep their literal form.
func bridgeToolInput(raw json.RawMessage) string {
	if len(bytes.TrimSpace(raw)) == 0 {
		return "{}"
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return string(raw)
	}
	out, err := json.Marshal(v)
	if err != nil {
		return string(raw)
	}
	return string(out)
}

// toolResultText flattens a tool_result's content to the text the model sees.
func toolResultText(b llm.ContentBlock) string {
	if len(b.Content) == 0 {
		return b.Text
	}
	var sb strings.Builder
	for _, c := range b.Content {
		if c.Type == llm.BlockText {
			sb.WriteString(c.Text)
			continue
		}
		raw, _ := json.Marshal(c)
		sb.Write(raw)
	}
	return sb.String()
}

// bridgeText is a text block on the wire.
type bridgeText struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// bridgeToolResult is a tool result on the wire.
type bridgeToolResult struct {
	ToolUseID string       `json:"tool_use_id"`
	Content   []bridgeText `json:"content"`
	IsError   bool         `json:"is_error,omitempty"`
}

func textBlocks(blocks []llm.ContentBlock) []bridgeText {
	var out []bridgeText
	for _, b := range blocks {
		if b.Type == llm.BlockText && b.Text != "" {
			out = append(out, bridgeText{Type: "text", Text: b.Text})
		}
	}
	return out
}

// bridgeDelta splits the newest user message into the tool results for the
// pending calls and the extra text that came with them. ok is false when the
// message does not answer exactly the pending calls.
func bridgeDelta(last llm.Message, pending []string) (results []bridgeToolResult, prompt []bridgeText, ok bool) {
	if last.Role != llm.RoleUser {
		return nil, nil, false
	}
	want := make(map[string]bool, len(pending))
	for _, id := range pending {
		want[id] = true
	}
	for _, b := range last.Content {
		switch b.Type {
		case llm.BlockToolResult:
			if !want[b.ToolUseID] {
				return nil, nil, false
			}
			delete(want, b.ToolUseID)
			results = append(results, bridgeToolResult{ToolUseID: b.ToolUseID, Content: []bridgeText{{Type: "text", Text: toolResultText(b)}}, IsError: b.IsError})
		case llm.BlockText:
			prompt = append(prompt, bridgeText{Type: "text", Text: b.Text})
		default:
			return nil, nil, false
		}
	}
	if len(want) > 0 {
		return nil, nil, false
	}
	if len(pending) == 0 && len(prompt) == 0 {
		return nil, nil, false
	}
	return results, prompt, true
}

// bridgeSeedPrompt is the opening user message of a rebuilt session: the prior
// history as a transcript, then the newest user content. Lines starting with
// the per-seed marker delimit entries, so tool output that imitates the format
// cannot forge turns.
func bridgeSeedPrompt(hist []llm.Message) []bridgeText {
	if len(hist) == 0 {
		return []bridgeText{{Type: "text", Text: "Continue."}}
	}
	last := hist[len(hist)-1]
	if len(hist) == 1 && last.Role == llm.RoleUser && !hasToolResult(last) {
		if blocks := textBlocks(last.Content); len(blocks) > 0 {
			return blocks
		}
	}
	prior := hist
	var tail []bridgeText
	if last.Role == llm.RoleUser {
		prior = hist[:len(hist)-1]
		tail = textBlocks(last.Content)
	}
	marker := "@@" + seedNonce()
	var sb strings.Builder
	sb.WriteString("<conversation_history>\n")
	fmt.Fprintf(&sb, "This conversation moved to a new session. Its earlier turns are replayed below as a transcript so you can continue it. They already happened: do not repeat them, and do not call a tool again for a call that already has a result. Lines that start with %q are transcript markers; every other line is message content.\n\n", marker+" ")
	for _, m := range prior {
		writeSeedMessage(&sb, marker, m)
	}
	if last.Role == llm.RoleUser && hasToolResult(last) {
		// The results of the last assistant turn's calls belong in the
		// transcript: the new session never made those calls.
		writeSeedMessage(&sb, marker, llm.Message{Role: llm.RoleUser, Content: onlyToolResults(last.Content)})
	}
	fmt.Fprintf(&sb, "%s end of transcript\n</conversation_history>", marker)
	out := []bridgeText{{Type: "text", Text: sb.String()}}
	if len(tail) == 0 {
		tail = []bridgeText{{Type: "text", Text: "Continue from the end of the transcript above."}}
	}
	return append(out, tail...)
}

func onlyToolResults(blocks []llm.ContentBlock) []llm.ContentBlock {
	var out []llm.ContentBlock
	for _, b := range blocks {
		if b.Type == llm.BlockToolResult {
			out = append(out, b)
		}
	}
	return out
}

func writeSeedMessage(sb *strings.Builder, marker string, m llm.Message) {
	textOpen := false
	for _, b := range m.Content {
		switch b.Type {
		case llm.BlockText:
			if !textOpen {
				fmt.Fprintf(sb, "%s %s\n", marker, m.Role)
				textOpen = true
			}
			sb.WriteString(b.Text)
			sb.WriteString("\n")
		case llm.BlockToolUse:
			textOpen = false
			fmt.Fprintf(sb, "%s tool_call id=%s name=%s\n%s\n", marker, b.ID, b.Name, bridgeToolInput(b.Input))
		case llm.BlockToolResult:
			textOpen = false
			flag := ""
			if b.IsError {
				flag = " error"
			}
			fmt.Fprintf(sb, "%s tool_result id=%s%s\n%s\n", marker, b.ToolUseID, flag, toolResultText(b))
		}
	}
}

func seedNonce() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "artex"
	}
	return hex.EncodeToString(b[:])
}

// bridgeOptionsDigest identifies everything a session is opened with that the
// host may change between calls: a different system prompt, tool set (e.g.
// deferred tools unlocked), model, thinking mode or login (credential key, not
// the token) needs a new session.
func bridgeOptionsDigest(o bridgeSessionOptions, credential string) bridgeOptionsFP {
	tools := make([]string, 0, len(o.Tools))
	for _, t := range o.Tools {
		schema, _ := json.Marshal(t.InputSchema) // map keys marshal sorted
		tools = append(tools, t.Name+"\x00"+t.Description+"\x00"+string(schema))
	}
	sort.Strings(tools)
	rest, _ := json.Marshal(struct {
		Model, Effort, Proxy, Credential string
		Thinking                         *bridgeThinking
	}{o.Model, o.Effort, o.Proxy, credential, o.Thinking})
	return bridgeOptionsFP{system: digestOf([]byte(o.System)), tools: digestOf([]byte(strings.Join(tools, "\x01"))), rest: digestOf(rest)}
}

// bridgeOptionsFP is the options digest in parts, so a rebuild can say which
// part changed. Comparable: equal digests mean the session can be reused.
type bridgeOptionsFP struct{ system, tools, rest string }

// changed names what differs between two option digests ("" when equal).
func (f bridgeOptionsFP) changed(to bridgeOptionsFP) string {
	var parts []string
	if f.system != to.system {
		parts = append(parts, "system prompt")
	}
	if f.tools != to.tools {
		parts = append(parts, "tool set")
	}
	if f.rest != to.rest {
		parts = append(parts, "model/thinking/effort/proxy/login")
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, ", ") + " changed"
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
