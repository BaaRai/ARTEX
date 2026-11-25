package llmrec

import (
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mkilijanek/artex/db"
)

// Process-wide usage hook: one call per recorded LLM call that belongs to a task. It is
// observe-only and receives the same content-free row that is inserted into llm_usage
// (numbers, ids, profile and model names). It cannot fail or delay a call: it returns
// nothing, its panics are contained here, and it must not do I/O.
var (
	usageHookMu sync.RWMutex
	usageHookFn func(db.LLMUsage)

	usageHookPanicLog atomic.Int64 // unix nanos of the last logged panic
)

// usageHookPanicLogEvery limits the panic log line so a hook that panics on every call
// cannot flood the log.
const usageHookPanicLogEvery = time.Minute

// SetUsageHook installs (or, with nil, removes) the hook.
func SetUsageHook(f func(db.LLMUsage)) {
	usageHookMu.Lock()
	usageHookFn = f
	usageHookMu.Unlock()
}

// callUsageHook copies the hook under the lock and calls it outside it. Rows without a
// task id are ignored. A panic in the hook is recovered and logged (rate-limited).
func callUsageHook(u db.LLMUsage) {
	if u.TaskID == "" {
		return
	}
	usageHookMu.RLock()
	f := usageHookFn
	usageHookMu.RUnlock()
	if f == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			now := time.Now().UnixNano()
			last := usageHookPanicLog.Load()
			if now-last >= int64(usageHookPanicLogEvery) && usageHookPanicLog.CompareAndSwap(last, now) {
				log.Printf("[budget] hook panic: %v", r)
			}
		}
	}()
	f(u)
}
