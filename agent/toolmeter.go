package agent

import (
	"context"
	"fmt"
	"log"
	"runtime/debug"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mkilijanek/artex/budget"
)

// Process-wide tool-call hook. guardedTool.Call reports every tool call of a task run
// through it, by tool name only: no input, no output, no content. It is observe-only: it
// returns nothing, its panics are contained here, and it must not do I/O.
//
// Attribution is the RunInfo in the context the tool receives (every role attaches its
// own before calling AugmentTools, and the harness hands the same context to the tool).
// A call without a task id is NOT counted: that is the chat assistant (RunInfo has only
// a SessionID) and any run whose context carries no RunInfo. The main agent runs for a
// task and carries its id, so its calls are counted with the task.

// ToolCallHook receives one task-attributed tool call.
type ToolCallHook func(ri RunInfo, name string)

var (
	toolCallHookMu sync.RWMutex
	toolCallHookFn ToolCallHook

	toolCallHookPanicLog   atomic.Int64 // unix nanos of the last logged panic
	toolCallHookSuppressed atomic.Int64 // panics left out of the log since the last logged one
)

// toolCallHookPanicLogEvery limits the panic log line so a hook that panics on every
// call cannot flood the log.
const toolCallHookPanicLogEvery = time.Minute

// SetToolCallHook installs (or, with nil, removes) the hook.
func SetToolCallHook(f ToolCallHook) {
	toolCallHookMu.Lock()
	toolCallHookFn = f
	toolCallHookMu.Unlock()
}

// toolCallsExcluded names the tools the SDK runs itself: they never pass a guardedTool, so
// their calls are not counted. TestExcludedToolsMatchSDKOptions checks the list against the
// SDK options the planner and worker set.
var toolCallsExcluded = []string{"web_search"}

// ToolCallsExcluded returns the names of the tools whose calls are never counted.
func ToolCallsExcluded() []string { return slices.Clone(toolCallsExcluded) }

// meterToolCall copies the hook under the lock and calls it outside it. A panic in the
// hook is recovered and logged (rate-limited) with its type, the count of panics left out since
// the last line and the stack, never with the panic value; it never changes the tool result.
func meterToolCall(ctx context.Context, name string) {
	toolCallHookMu.RLock()
	f := toolCallHookFn
	toolCallHookMu.RUnlock()
	if f == nil {
		return
	}
	ri := RunInfoFrom(ctx)
	if ri.TaskID == 0 {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			now := time.Now().UnixNano()
			last := toolCallHookPanicLog.Load()
			if now-last >= int64(toolCallHookPanicLogEvery) && toolCallHookPanicLog.CompareAndSwap(last, now) {
				note := ""
				if n := toolCallHookSuppressed.Swap(0); n > 0 {
					note = fmt.Sprintf(", %d similar panics suppressed", n)
				}
				log.Printf("[budget] hook panic (%s)%s\n%s", budget.PanicSummary(r), note, debug.Stack())
			} else {
				toolCallHookSuppressed.Add(1)
			}
		}
	}()
	f(ri, name)
}
