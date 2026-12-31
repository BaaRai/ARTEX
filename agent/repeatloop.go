package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// ErrRepeatLoopDetected ends a run that repeats the identical coordination
// call (task_brief / refused goal_met) with identical output consecutively,
// or repeats an identical traffic_search / record_fact with identical output
// without substantive progress in between.
var ErrRepeatLoopDetected = errors.New("repeat loop detected")

type RepeatLoopError struct {
	Tool  string
	Count int
}

func (e *RepeatLoopError) Error() string {
	return fmt.Sprintf("%v: %s returned identical output %d times for identical input without progress in between; stop repeating it: it is already recorded/known, move on to different work or conclude", ErrRepeatLoopDetected, e.Tool, e.Count)
}
func (e *RepeatLoopError) Is(target error) bool { return target == ErrRepeatLoopDetected }

const repeatLoopThreshold = 3

var repeatLoopTools = map[string]bool{"goal_met": true, "task_brief": true, "traffic_search": true, "record_fact": true}

// repeatLoopProgressTool reports whether a tool makes substantive progress
// when it succeeds with a result not seen before in this run (a newly
// recorded fact/finding, a newly inspected traffic record, a new intent, …).
// Such progress resets the traffic_search/record_fact repeat counts:
// searching again after inspecting a record and recording a new fact is
// work, not a loop. Interleaved calls that succeed identically, fail, or
// merely read/execute (Bash, list_*) do not reset.
func repeatLoopProgressTool(tool string) bool {
	switch {
	case tool == "traffic_get", tool == "prove_goal":
		return true
	case strings.HasPrefix(tool, "record_"), strings.HasPrefix(tool, "report_"),
		strings.HasPrefix(tool, "add_"), strings.HasPrefix(tool, "ingest_"):
		return true
	}
	return false
}

type repeatLoopDetector struct {
	pending  map[string]string // toolUseID -> tool+"\x00"+canonical input
	lastSig  string
	lastHash string
	repeats  int
	counts   map[string]int  // traffic_search/record_fact: sig+output hash -> count since last progress
	progress map[string]bool // progress sig+output hash already seen this run
}

func newRepeatLoopDetector() *repeatLoopDetector {
	return &repeatLoopDetector{pending: map[string]string{}, counts: map[string]int{}, progress: map[string]bool{}}
}

func (d *repeatLoopDetector) onToolUse(toolUseID, toolName, inputJSON string) {
	if d == nil {
		return
	}
	if !repeatLoopTools[toolName] {
		d.lastSig, d.lastHash, d.repeats = "", "", 0
	}
	d.pending[toolUseID] = toolName + "\x00" + canonicalToolInput(inputJSON)
}

// onToolResult returns a *RepeatLoopError after repeatLoopThreshold identical
// task_brief / refused goal_met results consecutively, or identical
// traffic_search / record_fact results with no substantive progress between
// them. A successful goal_met is NOT cut short here: the planner's
// terminal-proof provider ends that run through the normal KindResult path
// (completed reason, result activity, usage), and a repeat goal_met call is
// refused by the tool itself and counted below like any refused call.
func (d *repeatLoopDetector) onToolResult(toolUseID, output string, isError bool) error {
	if d == nil {
		return nil
	}
	sig, ok := d.pending[toolUseID]
	delete(d.pending, toolUseID)
	if !ok {
		return nil
	}
	tool := strings.SplitN(sig, "\x00", 2)[0]
	if tool == "goal_met" && !isError {
		d.lastSig, d.lastHash, d.repeats = "", "", 0
		return nil
	}
	norm := strings.TrimSpace(untrustedFenceRe.ReplaceAllString(output, ""))
	h := sha256.Sum256([]byte(norm))
	hash := hex.EncodeToString(h[:])
	if !isError && tool != "record_fact" && repeatLoopProgressTool(tool) &&
		!strings.Contains(norm, "already_recorded") && !strings.Contains(norm, "fact already recorded") {
		// First sighting of this progress result: the run moved, so earlier
		// repeats no longer count toward a loop. A duplicate record_fact
		// (already_recorded) is not progress and falls through to counting.
		if key := sig + "\x00" + hash; !d.progress[key] {
			d.progress[key] = true
			clear(d.counts)
		}
	}
	if tool == "traffic_search" || tool == "record_fact" {
		// Identical input 3x with no progress in between is a loop
		// (observed: hundreds of identical calls within an hour).
		// traffic_search also keys on output (changed output = new
		// traffic, passes); record_fact keys on input alone because
		// each insert returns a fresh fact id, so output always differs.
		key := sig + "\x00" + hash
		if tool == "record_fact" {
			key = sig
		}
		d.counts[key]++
		if d.counts[key] >= repeatLoopThreshold {
			return &RepeatLoopError{Tool: tool, Count: d.counts[key]}
		}
		return nil
	}
	if !repeatLoopTools[tool] {
		return nil
	}
	if sig == d.lastSig && hash == d.lastHash {
		d.repeats++
	} else {
		d.lastSig, d.lastHash, d.repeats = sig, hash, 1
	}
	if d.repeats >= repeatLoopThreshold {
		return &RepeatLoopError{Tool: tool, Count: d.repeats}
	}
	return nil
}
