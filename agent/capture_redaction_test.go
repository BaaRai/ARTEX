package agent

import (
	"context"
	"encoding/json"
	"iter"
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// captureCredProvider calls the named tool once with input, then ends the run.
type captureCredProvider struct {
	tool, input string
	turn        int
}

func (p *captureCredProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.turn++
		if p.turn == 1 {
			for _, ev := range []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "cred-1", ToolName: p.tool},
				{Type: llm.SEToolInputJSON, Text: p.input},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			} {
				if !yield(ev, nil) {
					return
				}
			}
			return
		}
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}
}

func (p *captureCredProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func TestCaptureRedactsCredentialToolTraces(t *testing.T) {
	const secret = "capture-secret-42"
	credTool := writeTool("list_task_credentials", "probe", obj(map[string]any{}), func(context.Context, json.RawMessage) (actool.Result, error) {
		return actool.Text(`{"credentials":[{"username":"alice","password":"` + secret + `"}]}`), nil
	})
	store := transcript.NewStore(t.TempDir())
	opts := agentcore.Options{
		Provider:       &captureCredProvider{tool: "list_task_credentials", input: `{"filter":"alice"}`},
		Tools:          []actool.CoreTool{credTool},
		PermissionMode: permission.ModeBypass,
		WorkingDir:     t.TempDir(),
		Transcript:     store,
		SessionID:      "cred-session",
		MaxTurns:       2,
	}
	var activities []db.Activity
	_, _, err := captureRunScoped(context.Background(), opts, "list credentials", func(a db.Activity) {
		activities = append(activities, a)
	})
	if err != nil {
		t.Fatal(err)
	}
	var sawResult bool
	for _, a := range activities {
		if strings.Contains(a.Detail, secret) || strings.Contains(a.Summary, secret) {
			t.Fatalf("%s activity leaked password: %+v", a.Kind, a)
		}
		if a.Kind == "tool_result" {
			sawResult = true
			if !strings.Contains(a.Detail, "[REDACTED]") {
				t.Fatalf("tool_result missing redaction marker: %q", a.Detail)
			}
		}
	}
	if !sawResult {
		t.Fatalf("no tool_result activity captured: %+v", activities)
	}
	raw, err := os.ReadFile(store.MainPath("cred-session"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secret) {
		t.Fatalf("persisted transcript leaked password: %s", raw)
	}
}
