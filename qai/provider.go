package qai

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// FormatQuantum is the llm.Format sentinel for a Quantum AI inference backend.
// It is intentionally distinct from the classical formats: a QAI profile is
// keyless only when its vendor says so, and its requests travel through the
// job protocol below instead of Anthropic/OpenAI wire formats.
const FormatQuantum llm.Format = "quantum"

// InferenceProvider implements llm.Provider on top of a Quantum AI backend.
// It lets QUARTEX use a quantum/hybrid ML endpoint as one profile in the usual
// LLM failover chain (including llmpool health and recording).
type InferenceProvider struct {
	cfg     ProviderConfig
	client  *Client
	adapter *Adapter
}

// NewInferenceProvider builds an llm.Provider from a QAI provider config.
func NewInferenceProvider(cfg ProviderConfig) (llm.Provider, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	v, _ := VendorByID(cfg.Vendor)
	if !v.Supports(CapInference) {
		return nil, fmt.Errorf("vendor %s does not support QAI inference", cfg.Vendor)
	}
	client, err := NewClient(cfg)
	if err != nil {
		return nil, err
	}
	adapter, err := NewAdapter(cfg.Vendor)
	if err != nil {
		return nil, err
	}
	return &InferenceProvider{cfg: cfg, client: client, adapter: adapter}, nil
}

// inferenceRequest converts a provider-neutral LLM request into a QAI job.
func inferenceRequest(cfg ProviderConfig, req llm.CompletionRequest) Request {
	parts := append([]string(nil), req.System...)
	for _, m := range req.Messages {
		if text := strings.TrimSpace(m.Text()); text != "" {
			parts = append(parts, text)
		}
	}
	tools := make([]ToolSpec, 0, len(req.Tools))
	for _, t := range req.Tools {
		tools = append(tools, ToolSpec{Name: t.Name, Description: t.Description, Schema: t.InputSchema})
	}
	params := map[string]any{"max_tokens": req.MaxTokens}
	if req.Temperature != nil {
		params["temperature"] = *req.Temperature
	}
	if len(req.Stop) > 0 {
		params["stop"] = req.Stop
	}
	if req.Thinking != "" {
		params["thinking"] = req.Thinking
	}
	return Request{
		Kind: JobInference, Model: cfg.Model, Backend: cfg.Backend,
		Prompt: strings.Join(parts, "\n\n"), System: strings.Join(req.System, "\n\n"),
		Tools: tools, Params: params,
	}
}

// run submits the inference job and polls until it reaches a terminal state.
func (p *InferenceProvider) run(ctx context.Context, req llm.CompletionRequest) (Result, error) {
	job, res, err := p.adapter.Submit(ctx, p.client, p.cfg, inferenceRequest(p.cfg, req))
	if err != nil {
		return Result{}, err
	}
	if res != nil {
		if res.State == StateFailed {
			return Result{}, fmt.Errorf("QAI inference failed: %v", res.Values["error"])
		}
		return *res, nil
	}
	wait := p.client.http.Timeout
	if wait <= 0 {
		wait = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	for {
		res, err := p.adapter.Poll(ctx, p.client, p.cfg, job)
		if err != nil {
			return Result{}, err
		}
		if res.State.Terminal() {
			if res.State == StateFailed {
				return Result{}, fmt.Errorf("QAI inference failed: %v", res.Values["error"])
			}
			return *res, nil
		}
		select {
		case <-ctx.Done():
			return Result{}, fmt.Errorf("QAI inference timed out: %w", ctx.Err())
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// Complete implements llm.Provider.
func (p *InferenceProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	res, err := p.run(ctx, req)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	msg, stop := messageFromResult(res)
	return msg, stop, usageFromResult(res), nil
}

// Stream implements llm.Provider by emitting the completed job as normalized
// events. Quantum jobs are batch-oriented, so there is no token-by-token wire
// stream: the whole answer is emitted as one delta. This keeps the existing
// agent harness (which consumes normalized events) unchanged.
func (p *InferenceProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		res, err := p.run(ctx, req)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		msg, stop := messageFromResult(res)
		usage := usageFromResult(res)
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: usage}, nil) {
			return
		}
		for _, b := range msg.Content {
			switch b.Type {
			case llm.BlockText:
				if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: b.Text}, nil) {
					return
				}
			case llm.BlockToolUse:
				if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: b.ID, ToolName: b.Name}, nil) {
					return
				}
				if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(b.Input)}, nil) {
					return
				}
			}
		}
		if stop == "" {
			stop = "end_turn"
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop, Usage: usage}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

// messageFromResult maps a QAI result into the SDK's message model. Tool calls
// are accepted from a "tool_calls" array of {name, arguments/id} objects so a
// gateway can still drive the normal ARTEX agent loop.
func messageFromResult(res Result) (llm.Message, string) {
	msg := llm.Message{Role: llm.RoleAssistant}
	if text := strings.TrimSpace(res.Text); text != "" {
		msg.Content = append(msg.Content, llm.TextBlock(text))
	}
	if calls, ok := res.Values["tool_calls"].([]any); ok {
		for i, raw := range calls {
			m, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			name := deepString(m, "name", "tool", "function")
			if name == "" {
				continue
			}
			id := deepString(m, "id", "tool_use_id", "call_id")
			if id == "" {
				id = fmt.Sprintf("qai_tool_%d", i+1)
			}
			input := []byte("{}")
			if a := deepValueAny(m, "arguments", "input", "parameters"); a != nil {
				if b, err := json.Marshal(a); err == nil {
					input = b
				}
			}
			msg.Content = append(msg.Content, llm.ContentBlock{Type: llm.BlockToolUse, ID: id, Name: name, Input: input})
		}
	}
	if len(msg.Content) == 0 {
		msg.Content = append(msg.Content, llm.TextBlock(""))
	}
	stop := deepString(res.Values, "stop_reason", "stop")
	return msg, stop
}

func usageFromResult(res Result) llm.Usage {
	var u llm.Usage
	var raw map[string]any
	if len(res.Raw) > 0 {
		_ = json.Unmarshal(res.Raw, &raw)
	}
	for _, key := range []string{"usage", "token_usage", "counts"} {
		if obj, ok := deepValueAny(raw, key).(map[string]any); ok {
			u.InputTokens = intOr(deepValueAny(obj, "input_tokens", "prompt_tokens"), u.InputTokens)
			u.OutputTokens = intOr(deepValueAny(obj, "output_tokens", "completion_tokens"), u.OutputTokens)
			u.CacheReadTokens = intOr(deepValueAny(obj, "cache_read_tokens"), u.CacheReadTokens)
			u.CacheWriteTokens = intOr(deepValueAny(obj, "cache_write_tokens"), u.CacheWriteTokens)
		}
	}
	return u
}

// deepValueAny is deepValue with a fallback that decodes json.RawMessage input.
func deepValueAny(v any, keys ...string) any {
	if raw, ok := v.(json.RawMessage); ok && len(raw) > 0 {
		var decoded any
		if json.Unmarshal(raw, &decoded) == nil {
			v = decoded
		}
	}
	for _, k := range keys {
		if val := deepValue(v, k); val != nil {
			return val
		}
	}
	return nil
}

func intOr(v any, fallback int) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	}
	return fallback
}
