package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// Scheduler drives P3 triggers: on each tick it fires due interval triggers and
// scans for new findings / newly-met goals (any task) to fire event triggers.
// Each fire enqueues a NEW conversation on the agent's per-agent trigger queue
// (StartTriggeredRun): fires for the same agent run one at a time in FIFO order,
// distinct agents still run concurrently. State is persisted (per-trigger last_fire
// + finding watermark + fired-goal set) so a restart resumes without double-firing.
// Event conditions also carry a per-trigger activation stamp: a trigger only
// fires for events at or after the moment its condition became active, never
// for an event from just before activation that a cycle had not consumed yet.
// Triggers only attach to CUSTOM agents.
type Scheduler struct {
	s    *Server
	pg   *db.DB
	tick time.Duration
}

const (
	schedKeyLastFinding    = "last_finding_id"    // watermark: max finding node id fired for
	schedKeyFiredGoals     = "fired_goals"        // JSON array of goal node ids already fired
	schedKeyFiredTimeouts  = "fired_timeouts"     // JSON array of task ids already fired for task timeout
	schedKeyLastToolCall   = "last_toolcall_id"   // watermark: max activity id fired for tool call
	schedKeyLastTaskCreate = "last_taskcreate_id" // watermark: max task id fired for task create
)

func newScheduler(s *Server) *Scheduler {
	return &Scheduler{s: s, pg: s.m.pg, tick: 5 * time.Second}
}

// Run loops until ctx is done, ticking the scheduler. Started once from server New.
func (sc *Scheduler) Run(ctx context.Context) {
	if sc.pg == nil {
		return
	}
	seeded := sc.init()
	t := time.NewTicker(sc.tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sc.s.reconcileConcurrency() // concurrency cap: start queued tasks as free slots appear
			if !seeded {
				seeded = sc.init()
			}
			sc.step(seeded)
		}
	}
}

// init seeds the watermarks on first run so pre-existing findings/goals don't all
// fire at once — only events created AFTER the scheduler first starts count. It
// reports whether every state is known to exist: scanning events before that would
// fire for the whole history, so Run retries it.
func (sc *Scheduler) init() bool {
	err := errors.Join(
		sc.seedWatermark(schedKeyLastFinding, sc.pg.NewFindingsSince),
		sc.seedFiredSet(schedKeyFiredGoals, sc.pg.MetGoals),
		sc.seedFiredSet(schedKeyFiredTimeouts, sc.pg.TimedOutTasks),
		sc.seedWatermark(schedKeyLastToolCall, sc.pg.NewToolCallsSince),
		sc.seedWatermark(schedKeyLastTaskCreate, sc.pg.NewTasksSince),
	)
	if err != nil {
		log.Printf("[scheduler] init failed, retrying on the next tick: %v", err)
	}
	return err == nil
}

// seedWatermark saves the highest existing event id under key, unless a state is
// already there.
func (sc *Scheduler) seedWatermark(key string, eventsSince func(int64) ([]db.TaskEvent, error)) error {
	if raw, err := sc.pg.GetSchedState(key); err != nil || raw != "" {
		return err
	}
	events, err := eventsSince(0)
	if err != nil {
		return err
	}
	var maxID int64
	for _, e := range events {
		maxID = max(maxID, e.NodeID)
	}
	return sc.pg.SetSchedState(key, strconv.FormatInt(maxID, 10))
}

// seedFiredSet saves the ids of all existing events under key, unless a state is
// already there.
func (sc *Scheduler) seedFiredSet(key string, listEvents func() ([]db.TaskEvent, error)) error {
	if raw, err := sc.pg.GetSchedState(key); err != nil || raw != "" {
		return err
	}
	events, err := listEvents()
	if err != nil {
		return err
	}
	set := make(map[int64]bool, len(events))
	for _, e := range events {
		set[e.NodeID] = true
	}
	return sc.saveFiredSet(key, set)
}

// step fires the due interval triggers and, once init has seeded their state,
// scans for new events.
func (sc *Scheduler) step(seeded bool) {
	triggers, err := sc.pg.ListEnabledTriggers()
	if err != nil {
		return
	}
	// No early return when no trigger is enabled: the fire* scans below also
	// consume events (advance watermarks / fired sets), so a trigger enabled
	// later fires only for new events instead of replaying the backlog that
	// accumulated while none was enabled. Each scan already fires nothing
	// when its want list is empty.
	sc.fireIntervals(triggers)
	if !seeded {
		return
	}
	sc.fireFindings(triggers)
	sc.fireGoals(triggers)
	sc.fireTaskTimeouts(triggers)
	sc.fireToolCalls(triggers)
	sc.fireTaskCreates(triggers)
}

// activatedTriggers filters want to the triggers whose condition was already
// active when e occurred. Without this bound, an event from just before a
// trigger was enabled (but after the previous cycle consumed up to its
// watermark) would fire that trigger on the next cycle, alongside events
// from just after activation. A nil stamp means the condition was active
// before activation stamps existed, so it has no lower bound. A zero event
// time cannot be shown to predate activation, so it is not excluded.
func activatedTriggers(want []*db.AgentTrigger, e db.TaskEvent, at func(*db.AgentTrigger) *time.Time) []*db.AgentTrigger {
	var out []*db.AgentTrigger
	for _, tr := range want {
		stamp := at(tr)
		if stamp == nil || e.OccurredAt.IsZero() || !e.OccurredAt.Before(*stamp) {
			out = append(out, tr)
		}
	}
	return out
}

// fireIntervals fires triggers whose interval has elapsed since last_fire.
func (sc *Scheduler) fireIntervals(triggers []*db.AgentTrigger) {
	now := time.Now()
	for _, tr := range triggers {
		if tr.IntervalSec <= 0 {
			continue
		}
		due := tr.LastFire == nil || now.Sub(*tr.LastFire) >= time.Duration(tr.IntervalSec)*time.Second
		if !due {
			continue
		}
		_ = sc.pg.TouchTriggerFire(tr.ID)
		ctx := "\n\n[This run was triggered by the schedule]" + now.Format(" 2006-01-02 15:04:05 MST")
		sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("Scheduled trigger · %s", now.Format("15:04")), tr.IntervalMessage+ctx, 0, false, "", "")
	}
}

// fireFindings fires on_finding triggers for findings above the persisted
// watermark (monotonic node id → no double-fire across restarts).
func (sc *Scheduler) fireFindings(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnFinding {
			want = append(want, tr)
		}
	}
	last, ok := sc.watermark(schedKeyLastFinding)
	if !ok {
		return
	}
	events, err := sc.pg.NewFindingsSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark whether or not any on_finding trigger is active: a
	// finding fires only for triggers live at the moment it appears. Otherwise a
	// trigger enabled later would replay the entire historical backlog at once.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := findingTriggerContext(e)
		for _, tr := range activatedTriggers(want, e, func(tr *db.AgentTrigger) *time.Time { return tr.FindingEnabledAt }) {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("Finding trigger · task#%d", e.TaskID), tr.FindingMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	_ = sc.pg.SetSchedState(schedKeyLastFinding, strconv.FormatInt(maxID, 10))
}

// fireGoals fires on_goal_met triggers for met goals not yet in the fired set.
func (sc *Scheduler) fireGoals(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnGoalMet {
			want = append(want, tr)
		}
	}
	events, err := sc.pg.MetGoals()
	if err != nil || len(events) == 0 {
		return
	}
	// Mark goals as consumed whether or not a trigger is active, so enabling an
	// on_goal_met trigger later doesn't replay every already-met goal.
	fired, ok := sc.firedSet(schedKeyFiredGoals)
	if !ok {
		return
	}
	changed := false
	for _, e := range events {
		if fired[e.NodeID] {
			continue
		}
		fired[e.NodeID] = true
		changed = true
		if len(want) == 0 {
			continue
		}
		msgCtx := goalTriggerContext(e)
		for _, tr := range activatedTriggers(want, e, func(tr *db.AgentTrigger) *time.Time { return tr.GoalEnabledAt }) {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("Goal trigger · task#%d", e.TaskID), tr.GoalMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	if changed {
		if err := sc.saveFiredSet(schedKeyFiredGoals, fired); err != nil {
			log.Printf("[scheduler] save %s failed: %v", schedKeyFiredGoals, err)
		}
	}
}

// fireTaskTimeouts fires on_task_timeout triggers for tasks that newly reached
// status='timeout'. Tasks time out in deadline order, not id order, so fired
// tasks are kept in a persisted set (like goals) rather than an id watermark:
// a watermark would skip an older task that times out after a newer one.
func (sc *Scheduler) fireTaskTimeouts(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskTimeout {
			want = append(want, tr)
		}
	}
	// Consume the timeouts even with no active trigger — see fireFindings.
	for _, e := range sc.newTaskTimeouts() {
		if len(want) == 0 {
			continue
		}
		msgCtx := "\n\n[This run was triggered by a task timeout]"
		for _, tr := range activatedTriggers(want, e, func(tr *db.AgentTrigger) *time.Time { return tr.TaskTimeoutEnabledAt }) {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("Timeout trigger · task#%d", e.TaskID), tr.TaskTimeoutMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
}

// newTaskTimeouts returns the timed-out tasks not fired for yet and records
// them as consumed. A task that is no longer timed out (an operator revived
// it) leaves the set, so its next timeout fires again.
func (sc *Scheduler) newTaskTimeouts() []db.TaskEvent {
	events, err := sc.pg.TimedOutTasks()
	if err != nil {
		return nil
	}
	fired, ok := sc.firedSet(schedKeyFiredTimeouts)
	if !ok {
		return nil
	}
	current := make(map[int64]bool, len(events))
	var out []db.TaskEvent
	for _, e := range events {
		current[e.NodeID] = true
		if fired[e.NodeID] {
			continue
		}
		out = append(out, e)
	}
	if len(out) > 0 || len(current) != len(fired) {
		if err := sc.saveFiredSet(schedKeyFiredTimeouts, current); err != nil {
			log.Printf("[scheduler] save %s failed: %v", schedKeyFiredTimeouts, err)
		}
	}
	return out
}

// fireTaskCreates fires on_task_create triggers for tasks newly created above the
// persisted watermark (task id → no double-fire across restarts).
func (sc *Scheduler) fireTaskCreates(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskCreate {
			want = append(want, tr)
		}
	}
	last, ok := sc.watermark(schedKeyLastTaskCreate)
	if !ok {
		return
	}
	events, err := sc.pg.NewTasksSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := "\n\n[This run was triggered by task creation]"
		for _, tr := range activatedTriggers(want, e, func(tr *db.AgentTrigger) *time.Time { return tr.TaskCreateEnabledAt }) {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("Task-create trigger · task#%d", e.TaskID), tr.TaskCreateMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	_ = sc.pg.SetSchedState(schedKeyLastTaskCreate, strconv.FormatInt(maxID, 10))
}

// fireToolCalls fires on_tool_call triggers for tool calls (tool_result rows) above
// the persisted watermark whose tool name is in the trigger's selected set. The fire
// message carries the task id/desc/goal + tool name + (truncated) input & output.
func (sc *Scheduler) fireToolCalls(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnToolCall && len(tr.ToolNames) > 0 {
			want = append(want, tr)
		}
	}
	last, ok := sc.watermark(schedKeyLastToolCall)
	if !ok {
		return
	}
	events, err := sc.pg.NewToolCallsSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		// The call is recorded under the wrapper when the schema of a built-in tool
		// was deferred; a trigger names the tool.
		if inner, params, ok := intercept.UnwrapExtraTool(e.Tool, []byte(e.ToolInput)); ok && intercept.DeferrableBuiltin(inner) {
			e.Tool, e.ToolInput = inner, string(params)
		}
		// A failed finding write has no committed finding to report. Keep other
		// tool-error triggers available for user-defined automation.
		if e.ToolIsErr && e.Tool == "report_finding" {
			continue
		}
		msgCtx := toolCallTriggerContext(e)
		for _, tr := range activatedTriggers(want, e, func(tr *db.AgentTrigger) *time.Time { return tr.ToolCallEnabledAt }) {
			if !containsFold(tr.ToolNames, e.Tool) {
				continue
			}
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("Tool trigger · %s · task#%d", e.Tool, e.TaskID), tr.ToolCallMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	_ = sc.pg.SetSchedState(schedKeyLastToolCall, strconv.FormatInt(maxID, 10))
}

func findingTriggerContext(e db.TaskEvent) string {
	return "\n\n[This run was triggered by a task finding]" +
		agent.FrameTriggerData(fmt.Sprintf("Finding: [%s/%s] %s", e.VulnClass, e.Severity, e.Summary))
}

func goalTriggerContext(e db.TaskEvent) string {
	return "\n\n[This run was triggered by a task goal completion]" +
		agent.FrameTriggerData("Goal met: "+e.Summary)
}

func toolCallTriggerContext(e db.TaskEvent) string {
	errTag := ""
	if e.ToolIsErr {
		errTag = "[error] "
	}
	return "\n\n[This run was triggered by a tool call]" + agent.FrameTriggerData(
		fmt.Sprintf("Tool: %s\nInput: %s\nOutput: %s%s", e.Tool, trunc(e.ToolInput, 1500), errTag, trunc(e.ToolOutput, 1500)))
}

// containsFold reports whether name is in set (case-insensitive).
func containsFold(set []string, name string) bool {
	for _, s := range set {
		if strings.EqualFold(s, name) {
			return true
		}
	}
	return false
}

// trunc caps s to max runes, appending an ellipsis + original length when cut.
func trunc(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + fmt.Sprintf("…(truncated, %d chars in total)", len(r))
}

// watermark reads the last event id fired for. ok is false when it cannot be
// read: the caller must skip its scan, since 0 would replay the whole history.
func (sc *Scheduler) watermark(key string) (id int64, ok bool) {
	raw, err := sc.pg.GetSchedState(key)
	if err == nil && raw != "" {
		id, err = strconv.ParseInt(raw, 10, 64)
		if err == nil && id < 0 {
			err = fmt.Errorf("negative watermark %d", id)
		}
	}
	if err != nil {
		log.Printf("[scheduler] read %s failed, skipping its scan: %v", key, err)
		return 0, false
	}
	return id, true
}

// firedSet reads the ids already fired for. ok is false when they cannot be read:
// the caller must skip its scan, since an empty set would fire them all again.
func (sc *Scheduler) firedSet(key string) (set map[int64]bool, ok bool) {
	raw, err := sc.pg.GetSchedState(key)
	var ids []int64
	if err == nil && raw != "" {
		err = json.Unmarshal([]byte(raw), &ids)
		if err == nil && (ids == nil || slices.ContainsFunc(ids, func(id int64) bool { return id <= 0 })) {
			err = fmt.Errorf("malformed fired set %s", trunc(raw, 100)) // null or an id no event can have
		}
	}
	if err != nil {
		log.Printf("[scheduler] read %s failed, skipping its scan: %v", key, err)
		return nil, false
	}
	set = make(map[int64]bool, len(ids))
	for _, id := range ids {
		set[id] = true
	}
	return set, true
}

func (sc *Scheduler) saveFiredSet(key string, set map[int64]bool) error {
	ids := make([]int64, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	b, _ := json.Marshal(ids)
	return sc.pg.SetSchedState(key, string(b))
}
