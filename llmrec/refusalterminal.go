package llmrec

import (
	"context"
	"sync"
)

// Onda 3.2 — refusal-terminal plumbing. The recorder owns this ctx-carried
// flag so ANY wrapped provider stack below it (the onda-1 ladder among them)
// can announce "this call ended on the ladder's SECOND refusal" without
// llmrec importing agent: the ladder stamps it, Recorder.Stream/Complete read
// it after the call and persist status='refusal_terminal' instead of 'ok'.
// One flag per call; absent flag = today's behaviour untouched.

// RefusalTerminalFlag is the announcement channel (Set from below, read above).
type RefusalTerminalFlag struct {
	mu       sync.Mutex
	terminal bool
}

// Set marks the flag (idempotent).
func (f *RefusalTerminalFlag) Set() {
	f.mu.Lock()
	f.terminal = true
	f.mu.Unlock()
}

// Terminal reports whether the flag was stamped.
func (f *RefusalTerminalFlag) Terminal() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.terminal
}

type refusalTerminalKey struct{}

// WithRefusalTerminalFlag returns a ctx carrying a fresh flag plus the flag
// itself, for the callee to stamp when it detects the terminal condition.
func WithRefusalTerminalFlag(ctx context.Context) (context.Context, *RefusalTerminalFlag) {
	f := &RefusalTerminalFlag{}
	return context.WithValue(ctx, refusalTerminalKey{}, f), f
}

// RefusalTerminalFrom returns the flag carried by ctx, or nil when no pairing
// is active (bare callers keep passing straight through).
func RefusalTerminalFrom(ctx context.Context) *RefusalTerminalFlag {
	f, _ := ctx.Value(refusalTerminalKey{}).(*RefusalTerminalFlag)
	return f
}
