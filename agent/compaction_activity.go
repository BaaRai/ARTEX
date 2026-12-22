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

// report emits one compaction activity when the model-visible context shrank.
// The raw slice is not a good measure: the SDK retains the original history and
// inserts a boundary plus summary, so len grows even on a successful
// compaction. MessagesForAPI returns what the model actually sees.
func contentBlockBytes(blocks []llm.ContentBlock) int {
	n := 0
	for _, blk := range blocks {
		n += len(blk.Text) + len(blk.Thinking) + len(blk.Input) + contentBlockBytes(blk.Content)
	}
	return n
}

func visibleMessageBytes(msgs []llm.Message) int {
	n := 0
	for _, m := range msgs {
		n += contentBlockBytes(m.Content)
	}
	return n
}

func (c emittingCompactor) report(before, after []llm.Message) {
	if c.emit == nil {
		return
	}
	visBefore, visAfter := llm.MessagesForAPI(before), llm.MessagesForAPI(after)
	b, a := len(visBefore), len(visAfter)
	// Norma appends a boundary + summary to the full slice without dropping old
	// messages (so a 9 -> 9 compaction still advances len(after)), and
	// microCompact can clear tool-result bodies without changing slice lengths.
	if a >= b && len(after) <= len(before) && visibleMessageBytes(visAfter) >= visibleMessageBytes(visBefore) {
		return
	}
	c.emit(db.Activity{
		Worker:  "system",
		Kind:    "text",
		Summary: fmt.Sprintf("context compacted: %d → %d messages", b, a),
	})
}

func (c emittingCompactor) Pre(ctx context.Context, msgs []llm.Message, lastInputTokens int) []llm.Message {
	out := c.inner.Pre(ctx, msgs, lastInputTokens)
	c.report(msgs, out)
	return out
}

func (c emittingCompactor) Reactive(ctx context.Context, msgs []llm.Message) ([]llm.Message, bool) {
	out, ok := c.inner.Reactive(ctx, msgs)
	if ok {
		c.report(msgs, out)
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
