package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type stubCompactor struct {
	preOut      []llm.Message
	reactiveOut []llm.Message
	reactiveOK  bool
}

func (s stubCompactor) Pre(context.Context, []llm.Message, int) []llm.Message { return s.preOut }
func (s stubCompactor) Reactive(context.Context, []llm.Message) ([]llm.Message, bool) {
	return s.reactiveOut, s.reactiveOK
}
func (s stubCompactor) IsOverflow(error) bool { return false }

// Compaction emits one activity with the before/after message counts (I2).
func TestEmittingCompactorReportsSizes(t *testing.T) {
	var got []db.Activity
	c := emittingCompactor{
		inner: stubCompactor{
			preOut:      []llm.Message{llm.UserText("a")},
			reactiveOut: []llm.Message{llm.UserText("b")},
			reactiveOK:  true,
		},
		emit: func(a db.Activity) { got = append(got, a) },
	}
	msgs := []llm.Message{llm.UserText("1"), llm.UserText("2"), llm.UserText("3")}
	c.Pre(context.Background(), msgs, 0)
	if len(got) != 1 || !strings.Contains(got[0].Summary, "3 → 1") {
		t.Fatalf("Pre activity = %+v", got)
	}
	c.Reactive(context.Background(), msgs[:2])
	if len(got) != 2 || !strings.Contains(got[1].Summary, "2 → 1") {
		t.Fatalf("Reactive activity = %+v", got)
	}

	// No shrink → no activity.
	got = nil
	noop := emittingCompactor{
		inner: stubCompactor{preOut: []llm.Message{llm.UserText("a")}},
		emit:  func(a db.Activity) { got = append(got, a) },
	}
	noop.Pre(context.Background(), []llm.Message{llm.UserText("a")}, 0)
	if len(got) != 0 {
		t.Fatalf("unchanged history emitted %+v", got)
	}
}

// The SDK retains the original history and inserts a boundary plus summary, so
// the raw slice grows on a successful compaction. The activity must follow the
// model-visible list, not the raw one.
func TestEmittingCompactorMeasuresModelVisibleMessages(t *testing.T) {
	var got []db.Activity
	c := emittingCompactor{
		inner: stubCompactor{preOut: []llm.Message{
			llm.UserText("1"), llm.UserText("2"), llm.UserText("3"),
			llm.BoundaryMessage(llm.BoundaryMeta{Trigger: "auto"}),
			llm.UserText("summary"),
		}},
		emit: func(a db.Activity) { got = append(got, a) },
	}
	before := []llm.Message{llm.UserText("1"), llm.UserText("2"), llm.UserText("3"), llm.UserText("4")}
	c.Pre(context.Background(), before, 0)
	if len(got) != 1 || !strings.Contains(got[0].Summary, "4 → 1") {
		t.Fatalf("activity = %+v", got)
	}
}

func TestEmittingCompactorReportsMicroCompactionNestedToolResult(t *testing.T) {
	var got []db.Activity
	toolUse := llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{{Type: "tool_use", ID: "call_1", Name: "Bash"}},
	}
	before := []llm.Message{toolUse, {
		Role: llm.RoleUser,
		Content: []llm.ContentBlock{{
			Type:      "tool_result",
			ToolUseID: "call_1",
			Content:   []llm.ContentBlock{llm.TextBlock(strings.Repeat("x", 200))},
		}},
	}}
	after := []llm.Message{toolUse, {
		Role: llm.RoleUser,
		Content: []llm.ContentBlock{{
			Type:      "tool_result",
			ToolUseID: "call_1",
			Content:   []llm.ContentBlock{llm.TextBlock("cleared")},
		}},
	}}
	c := emittingCompactor{
		inner: stubCompactor{preOut: after},
		emit:  func(a db.Activity) { got = append(got, a) },
	}
	c.Pre(context.Background(), before, 0)
	if len(got) != 1 || !strings.Contains(got[0].Summary, "2 → 2") {
		t.Fatalf("micro-compaction activity = %+v, want 2 → 2", got)
	}
}
