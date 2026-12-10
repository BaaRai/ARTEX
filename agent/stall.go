package agent

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/intercept"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// Stall guard: a worker that keeps calling tools without writing anything back
// (no fact, asset, finding, hypothesis, capability or coverage record) is usually
// spinning on variations that teach it nothing, while every turn re-sends its
// whole context. After DefaultWorkerStallLimit such calls in a row, further
// action tools are refused with a message telling the worker to record what it
// learned (a negative result counts) and finish. Writing back resets the count,
// so a productive worker is never stopped. ARTEX_WORKER_STALL_LIMIT overrides
// the limit; 0 turns the guard off.

// DefaultWorkerStallLimit is the number of consecutive tool calls without a
// write-back after which action tools are refused.
const DefaultWorkerStallLimit = 25

// stallProgressTools reset the count: they put what the worker learned into the graph.
var stallProgressTools = map[string]bool{
	"record_fact": true, "insert_assets": true, "report_finding": true,
	"upsert_hypothesis": true, "record_capability": true, "record_coverage": true,
	"save_task_credential": true, "ingest_scan_output": true, "ingest_bbot": true,
	"update_finding_report": true, "bind_finding_traffic": true,
}

// stallNeutralTools neither count nor reset: reading back the graph or polling a
// background job is not spinning, and must stay available to a stalled worker
// so it can look up what to record.
var stallNeutralTools = map[string]bool{
	"TaskOutput": true, "graph_overview": true, "node_detail": true, "list_facts": true,
	"list_findings": true, "list_assets": true, "task_brief": true, "get_intent_context": true,
	"search_all_worker_traces": true, "list_worker_traces": true, "get_worker_trace": true,
	"expand_digest": true,
}

// stallAlwaysAllowed are never refused: write-backs, the operator hand-off, and
// lease bookkeeping a worker may need in order to finish cleanly.
var stallAlwaysAllowed = map[string]bool{
	"ask_operator": true, "lease_status": true, "wait_for_lease": true, "TodoWrite": true,
}

func workerStallLimit() int {
	v := strings.TrimSpace(os.Getenv("ARTEX_WORKER_STALL_LIMIT"))
	if v == "" {
		return DefaultWorkerStallLimit
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return DefaultWorkerStallLimit
	}
	return n
}

type stallHooks struct {
	inner harness.HookRunner
	limit int
	mu    sync.Mutex
	idle  int // consecutive tool calls since the last write-back
}

// StallHooks wraps hooks (which may be nil) with the stall guard. With the guard
// off it returns hooks unchanged.
func StallHooks(hooks harness.HookRunner, limit int) harness.HookRunner {
	if limit <= 0 {
		return hooks
	}
	return &stallHooks{inner: hooks, limit: limit}
}

func (h *stallHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	// Inner hooks (planner steering, budget wrap-up) speak first, so their
	// messages still reach a stalled worker.
	var updated []byte
	if h.inner != nil {
		block, msg, upd := h.inner.PreToolUse(ctx, name, input)
		if block {
			return block, msg, upd
		}
		updated = upd
	}
	if tool := stallToolName(name, input); stallCounts(tool) {
		h.mu.Lock()
		stalled := h.idle >= h.limit
		h.mu.Unlock()
		if stalled {
			return true, fmt.Sprintf("Refused: %d tool calls in a row without recording anything. "+
				"Stop exploring variations. Record what you have learned with record_fact (a negative result such as "+
				"\"not vulnerable to X, tried A, B, C\" is a valid fact), report any finding, then end your run. "+
				"Recording a fact lets you continue if you have a concrete new lead.", h.limit), nil
		}
	}
	return false, "", updated
}

// stallToolName is the tool a call really runs: a deferred tool arrives wrapped
// as ExecuteExtraTool{tool_name}.
func stallToolName(name string, input []byte) string {
	tool, _, _ := intercept.UnwrapExtraTool(name, input)
	return tool
}

// stallCounts reports whether a call adds to the idle count (and is refused once stalled).
func stallCounts(tool string) bool {
	return !stallProgressTools[tool] && !stallAlwaysAllowed[tool] && !stallNeutralTools[tool]
}

func (h *stallHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	tool := stallToolName(name, input)
	h.mu.Lock()
	switch {
	case stallProgressTools[tool] && !isErr:
		h.idle = 0
	case stallCounts(tool):
		h.idle++
	}
	h.mu.Unlock()
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h *stallHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		return h.inner.Stop(ctx, messages)
	}
	return false, nil, ""
}
