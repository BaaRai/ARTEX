package llmrec

import (
	"context"
	"sync"
)

// Onda 7 T3 — served-model plumbing. The normalized Norma stream cannot see
// which model actually answered on the wire, so any wrapped provider stack
// below the recorder (the onda-1 ladder among them) announces the served
// model through this ctx-carried flag — same pattern as RefusalTerminalFlag:
// stamped from below, read above by Recorder.Stream/Complete and persisted
// next to the requested model in llm_usage.served_model. One flag per call;
// absent flag or unstamped = requested model stands (fresh rows are never
// NULL; legacy rows stay NULL = unknown).

// ServedModelFlag is the announcement channel (Set from below, read above).
type ServedModelFlag struct {
	mu    sync.Mutex
	model string
}

// Set records the model that answered (idempotent in practice).
func (f *ServedModelFlag) Set(model string) {
	f.mu.Lock()
	f.model = model
	f.mu.Unlock()
}

// Get returns the stamped model, "" when unstamped.
func (f *ServedModelFlag) Get() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.model
}

type servedModelKey struct{}

// WithServedModelFlag returns a ctx carrying a fresh flag plus the flag
// itself, for the callee to stamp when it knows which model answered.
func WithServedModelFlag(ctx context.Context) (context.Context, *ServedModelFlag) {
	f := &ServedModelFlag{}
	return context.WithValue(ctx, servedModelKey{}, f), f
}

// ServedModelFrom returns the flag carried by ctx, or nil when no pairing is
// active (bare callers keep passing straight through).
func ServedModelFrom(ctx context.Context) *ServedModelFlag {
	f, _ := ctx.Value(servedModelKey{}).(*ServedModelFlag)
	return f
}
