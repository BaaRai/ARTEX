package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// ErrGoalMetTerminal ends a planner round immediately after a successful
// goal_met: the tool only sets ToolSet.GoalMet, which the engine reads after
// Plan returns, so without this the model can (and did, 188+/hr) keep
// calling goal_met inside one round that never ends.
var ErrGoalMetTerminal = errors.New("goal_met acknowledged: planning round ends, task completes")

// ErrRepeatLoopDetected ends a run that repeats the identical coordination
// call (task_brief / refused goal_met) with identical output consecutively.
var ErrRepeatLoopDetected = errors.New("repeat loop detected")

type RepeatLoopError struct {
	Tool  string
	Count int
}

func (e *RepeatLoopError) Error() string {
	return fmt.Sprintf("%v: %s returned identical output %d times consecutively for identical input; stop repeating it: it is already recorded/known, move on to different work or conclude", ErrRepeatLoopDetected, e.Tool, e.Count)
}
func (e *RepeatLoopError) Is(target error) bool { return target == ErrRepeatLoopDetected }

const repeatLoopThreshold = 3

var repeatLoopTools = map[string]bool{"goal_met": true, "task_brief": true, "traffic_search": true, "record_fact": true}

type repeatLoopDetector struct {
	pending  map[string]string // toolUseID -> tool+"\x00"+canonical input
	lastSig  string
	lastHash string
	repeats  int
	counts   map[string]int // traffic_search/record_fact: sig+output hash -> count within run (non-consecutive)
}

func newRepeatLoopDetector() *repeatLoopDetector {
	return &repeatLoopDetector{pending: map[string]string{}, counts: map[string]int{}}
}

func (d *repeatLoopDetector) onToolUse(toolUseID, toolName, inputJSON string) {
	if d == nil {
		return
	}
	if !repeatLoopTools[toolName] {
		d.lastSig, d.lastHash, d.repeats = "", "", 0
		return
	}
	if toolName == "traffic_search" || toolName == "record_fact" {
		// These repeats are counted per signature across the whole run
		// (workers interleave variants); do not touch goal/task streak.
		d.pending[toolUseID] = toolName + "\x00" + canonicalToolInput(inputJSON)
		return
	}
	d.pending[toolUseID] = toolName + "\x00" + canonicalToolInput(inputJSON)
}

// onToolResult returns ErrGoalMetTerminal on the first successful goal_met,
// or a *RepeatLoopError after repeatLoopThreshold consecutive identical
// task_brief / refused goal_met results.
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
		return ErrGoalMetTerminal
	}
	norm := strings.TrimSpace(untrustedFenceRe.ReplaceAllString(output, ""))
	h := sha256.Sum256([]byte(norm))
	hash := hex.EncodeToString(h[:])
	if tool == "traffic_search" || tool == "record_fact" {
		// Identical input returning identical output 3x in one run is a loop
		// (task 9: traffic_search 284x/60m, record_fact 103x/10m on 3 facts).
		// Changed output (new traffic, a newly inserted fact id) passes.
		key := sig + "\x00" + hash
		d.counts[key]++
		if d.counts[key] >= repeatLoopThreshold {
			return &RepeatLoopError{Tool: tool, Count: d.counts[key]}
		}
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
