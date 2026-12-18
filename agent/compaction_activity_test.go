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
