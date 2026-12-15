package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"strings"

	"github.com/Autumn-27/norma/llm"
)

type chatgptProvider struct {
	client *ChatGPTAppServerClient
	model  string
}

func (p *chatgptProvider) UsesChatGPTOAuth() bool {
	return p.client != nil && p.client.cfg.Enabled && p.client.cfg.AllowProfileSelect
}

func (p *chatgptProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		stopped := false
		result, err := p.client.Complete(ctx, p.model, strings.Join(req.System, "\n\n"), encodeChatGPTRequest(req), chatGPTTools(req.Tools), func(delta string) bool {
			stopped = !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: delta}, nil)
			return !stopped
		})
		if stopped {
			return
		}
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: result.StopReason, Usage: result.Usage}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *chatgptProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	result, err := p.client.Complete(ctx, p.model, strings.Join(req.System, "\n\n"), encodeChatGPTRequest(req), chatGPTTools(req.Tools), nil)
	if err != nil {
		return llm.Message{}, "", result.Usage, err
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockText, Text: result.Text}}}, result.StopReason, result.Usage, nil
}

func chatGPTTools(in []llm.ToolSchema) []ChatGPTDynamicTool {
	out := make([]ChatGPTDynamicTool, 0, len(in))
	for _, tool := range in {
		out = append(out, ChatGPTDynamicTool{Name: tool.Name, Description: tool.Description, InputSchema: tool.InputSchema})
	}
	return out
}

// encodeChatGPTRequest gives Codex the complete ARTEX conversation as one
// user-owned input item. The App Server remains the execution boundary; this
// representation prevents ARTEX transcripts from being mistaken for Codex
// history and avoids persisting duplicated credentials or hidden state.
func encodeChatGPTRequest(req llm.CompletionRequest) string {
	payload := struct {
		Messages  []llm.Message    `json:"messages"`
		Tools     []llm.ToolSchema `json:"tools,omitempty"`
		MaxTokens int              `json:"max_tokens,omitempty"`
	}{req.Messages, req.Tools, req.MaxTokens}
	b, err := json.Marshal(payload)
	if err != nil {
		return fmt.Sprintf("ARTEX request could not be encoded: %v", err)
	}
	return "ARTEX completion request (follow the conversation and use only ARTEX dynamic tools):\n" + string(b)
}
