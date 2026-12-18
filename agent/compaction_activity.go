package agent

import (
	"context"
	"fmt"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// emittingCompactor wraps the SDK compactor and reports context compaction as
// an activity with the before/after message counts (I2). It is installed only
// for agent runs that have an emit callback; everything else keeps the plain
// Options.Compaction path.
type emittingCompactor struct {
	inner harness.Compactor
	emit  func(db.Activity)
}

// report emits one compaction activity when the message list actually shrank.
func (c emittingCompactor) report(before, after int) {
	if c.emit == nil || after >= before {
		return
	}
	c.emit(db.Activity{
		Worker:  "system",
		Kind:    "text",
		Summary: fmt.Sprintf("context compacted: %d → %d messages", before, after),
	})
}

func (c emittingCompactor) Pre(ctx context.Context, msgs []llm.Message, lastInputTokens int) []llm.Message {
	out := c.inner.Pre(ctx, msgs, lastInputTokens)
	c.report(len(msgs), len(out))
	return out
}

func (c emittingCompactor) Reactive(ctx context.Context, msgs []llm.Message) ([]llm.Message, bool) {
	out, ok := c.inner.Reactive(ctx, msgs)
	if ok {
		c.report(len(msgs), len(out))
	}
	return out, ok
}

func (c emittingCompactor) IsOverflow(err error) bool { return c.inner.IsOverflow(err) }

// withEmittingCompactor moves opts.Compaction into an emitting Compactor when an
// emit callback exists. The summarizer is the same one agentcore would build
// (the run's provider), so behaviour is unchanged apart from the activity.
func withEmittingCompactor(opts *agentcore.Options, emit func(db.Activity)) {
	if opts == nil || opts.Compaction == nil || emit == nil {
		return
	}
	inner := compaction.New(*opts.Compaction, compaction.ProviderSummarizer(opts.Provider, opts.MaxTokens, opts.NonStreaming))
	opts.Compactor = emittingCompactor{inner: inner, emit: emit}
	opts.Compaction = nil
}
