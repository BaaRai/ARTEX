package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

// chatGPTHandlerProvider binds the current ARTEX tool registry to provider
// calls. Codex invokes dynamic tools while its turn is in flight, before
// Norma's response-side tool loop can see a tool-use event.
type chatGPTHandlerProvider struct {
	inner   llm.Provider
	handler ChatGPTToolHandler
}

func (p *chatGPTHandlerProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return p.inner.Stream(withChatGPTToolHandler(ctx, p.handler), req)
}

func (p *chatGPTHandlerProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return p.inner.Complete(withChatGPTToolHandler(ctx, p.handler), req)
}

// chatGPTToolDispatcher is the provider-side equivalent of Norma's execOne.
// It preserves the same validation, permission, approval, hook, output, and
// tool-context boundaries for tools supplied to the ARTEX run.
func chatGPTToolDispatcher(opts agentcore.Options) ChatGPTToolHandler {
	tools := tool.NewRegistry(opts.Tools...)
	mode := opts.PermissionMode
	if mode == "" {
		mode = permission.ModeDefault
	}
	return func(ctx context.Context, call ChatGPTToolCall) (ChatGPTToolResult, error) {
		t, ok := tools.Get(call.Tool)
		if !ok {
			return chatGPTToolError(fmt.Sprintf("unknown tool %q", call.Tool)), nil
		}
		input, err := json.Marshal(call.Arguments)
		if err != nil {
			return chatGPTToolError("invalid tool arguments"), nil
		}
		if raw, ok := t.(interface{ AcceptsRawInput() bool }); !ok || !raw.AcceptsRawInput() {
			if err := tool.ValidateInput(t.InputSchema(), input); err != nil {
				return chatGPTToolError("invalid tool input: " + err.Error()), nil
			}
		}
		pc := permission.Context{Mode: mode, WorkingDir: opts.WorkingDir, Allowed: opts.AllowedTools, Disallowed: opts.DisallowedTools}
		decision := permission.Evaluate(ctx, permission.Request{
			ToolName:     call.Tool,
			Input:        input,
			IsReadOnly:   t.IsReadOnly(input),
			ToolDecision: t.CheckPermissions(ctx, input, pc),
			Ctx:          pc,
			Ask:          opts.CanUseTool,
		})
		if decision.Behavior != permission.Allow {
			message := decision.Message
			if message == "" {
				message = "denied"
			}
			return chatGPTToolError("tool call was not permitted: " + message), nil
		}
		if len(decision.UpdatedInput) > 0 {
			input = decision.UpdatedInput
		}
		if opts.Hooks != nil {
			blocked, message, updated := opts.Hooks.PreToolUse(ctx, call.Tool, input)
			if blocked {
				return chatGPTToolError("blocked by hook: " + message), nil
			}
			if len(updated) > 0 {
				input = updated
			}
		}
		tc := &tool.ToolContext{
			WorkingDir: opts.WorkingDir, ToolUseID: call.CallID,
			OutputDir: opts.ToolOutputDir, MaxOutputChars: opts.MaxToolOutputChars, Env: opts.BashEnv,
		}
		result, callErr := t.Call(ctx, input, tc)
		if callErr != nil {
			result = tool.Errorf("Error: " + callErr.Error())
		}
		for i, block := range result.Content {
			if block.Type == llm.BlockText {
				result.Content[i].Text = tool.CaptureOnce(tc, block.Text)
			}
		}
		if opts.Hooks != nil {
			raw, _ := json.Marshal(result.Flatten())
			opts.Hooks.PostToolUse(ctx, call.Tool, input, raw, result.IsError)
		}
		if len(result.Content) == 0 {
			result.Content = []llm.ContentBlock{llm.TextBlock("(no output)")}
		}
		items := make([]map[string]any, 0, len(result.Content))
		for _, block := range result.Content {
			if block.Type == llm.BlockText {
				items = append(items, map[string]any{"type": "inputText", "text": block.Text})
			}
		}
		return ChatGPTToolResult{ContentItems: items, Success: !result.IsError}, nil
	}
}

func chatGPTToolError(message string) ChatGPTToolResult {
	return ChatGPTToolResult{Success: false, ContentItems: []map[string]any{{"type": "inputText", "text": message}}}
}
