package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

type goalSpec struct {
	Text      string
	VulnClass string
}

// launchTask runs the shared post-creation sequence for a task created via ANY
// path (HTTP createTask or orchestration spawn_task), avoiding copy-paste in both places:
//  1. seed the root assets to feed the event-driven loop;
//  2. an optional seed intent so the worker starts without waiting for the first planner round;
//  3. decompose goals asynchronously in the background (emit a "round 0 goal decomposition" round + LLM decomposition steps + each goal, visible in the UI),
//     then engine.Run once done — the engine starts only after the goal nodes are ready, avoiding a race where the planner runs before the goals exist.
//
// Asynchronous (goroutine) so the caller returns immediately; both paths behave the same: the task exists in seconds and goals decompose in the background.
func (s *Server) launchTask(t *Task, seedText string, seedFirstIntent bool) {
	if !s.engine.beginTaskOperation(t.ID) {
		return
	}
	if target, ok := s.permittedSeedTarget(t, seedText); ok {
		if s.seedRoot(t, target) && target.url != "" {
			s.fingerprintTaskAsync(t, target.url)
		}
	}
	if seedFirstIntent {
		s.seedFirstIntent(t)
	}
	s.engine.decInflight(t.ID)
	if _, err := s.admitTask(t, "bootstrap"); err != nil {
		log.Printf("[concurrency] task %s failed to start: %v", t.ID, err)
	}
}

// permittedSeedTarget picks the root target of a new task: the best target in
// text that the global and task intercept rules permit, else one that an exact
// task allow rule names. A target that the rules refuse or the text excludes is
// never picked.
func (s *Server) permittedSeedTarget(t *Task, text string) (seedTarget, bool) {
	candidates := s.seedCandidates(t, text)
	var block, allow []db.AssetInterceptRule
	if as := s.m.Assets(); as != nil {
		taskID, _ := strconv.ParseInt(t.ID, 10, 64)
		global, err := as.ListAssetInterceptRules()
		if err == nil {
			block, allow, err = as.TaskInterceptRulesSplit(taskID)
		}
		if err != nil {
			log.Printf("[seed] task %s: could not read the intercept rules; no site created: %v", t.ID, err)
			return seedTarget{}, false
		}
		block = append(block, global...)
	}
	target, ok := firstPermittedTarget(text, candidates, block, allow)
	if !ok {
		log.Printf("[seed] task %s: no permitted target host/IP in %q or the task allow rules; no site created (configure scope manually)", t.ID, text)
	}
	return target, ok
}

// firstPermittedTarget returns the first of candidates, the targets of text, that
// the rules permit. Without one it takes a target that an allow rule names
// exactly and text does not exclude; that one has no URL to fetch, because the
// text does not offer it.
func firstPermittedTarget(text string, candidates []seedTarget, block, allow []db.AssetInterceptRule) (seedTarget, bool) {
	for _, c := range candidates {
		if permittedTarget(c, block, allow) {
			return c, true
		}
	}
	fromRules := exactAllowTargets(allow)
	hosts := make([]string, len(fromRules))
	for i, c := range fromRules {
		hosts[i] = canonicalTargetHost(c.host)
	}
	mentions, _ := readHostMentions(text, hosts...)
	for _, c := range fromRules {
		if permittedTarget(c, block, allow) && !mentions.excludesRule(c, candidates) {
			c.url = ""
			return c, true
		}
	}
	return seedTarget{}, false
}

func permittedTarget(c seedTarget, block, allow []db.AssetInterceptRule) bool {
	var domains, ips []string
	if _, isIP := db.CanonicalInterceptIP(c.host); isIP {
		ips = []string{c.host}
	} else {
		domains = []string{c.host}
	}
	// Block rules also see the root URL that would be stored; an allow rule
	// has to match the URL as named.
	named := cmp.Or(c.url, c.rootURL())
	if _, _, denied := db.MatchAssetInterceptRules(block, domains, ips, []string{named, c.rootURL()}); denied {
		return false
	}
	return db.EvaluateAssetGate(nil, allow, domains, ips, []string{named}).Allowed
}

// exactAllowTargets returns the targets that enabled allow rules name exactly.
func exactAllowTargets(allow []db.AssetInterceptRule) []seedTarget {
	var out []seedTarget
	for _, r := range allow {
		if !r.Enabled {
			continue
		}
		switch r.Kind {
		case "exact_url":
			if c := targetCandidates(r.Pattern, nil, false); len(c) > 0 && c[0].url != "" {
				out = append(out, c[0])
			}
		case "exact_domain":
			if d := db.CanonicalInterceptDomain(r.Pattern); d != "" {
				out = append(out, seedTarget{"https", d, 443, ""})
			}
		case "exact_ip":
			if ip, ok := db.CanonicalInterceptIP(r.Pattern); ok {
				out = append(out, seedTarget{"http", ip, 80, ""})
			}
		}
	}
	return out
}

func (s *Server) startTaskEngine(t *Task) {
	ctx := s.engine.execContextFor(s.ctx, t.ID)
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
		Summary: "round 0 goal decomposition"})
	goals, err := s.createGoals(ctx, t, func(r db.Activity) {
		s.engine.emitActivity(t, r)
	})
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	if err != nil {
		log.Printf("[goals] task %s goal decomposition failed: %v", t.ID, err)
		s.engine.emitActivity(t, db.Activity{
			Worker:  "planner",
			Kind:    "result",
			IsError: true,
			Summary: "Goal decomposition failed: " + err.Error(),
			Detail:  err.Error(),
		})
		if won, ferr := s.m.SetTaskStatusGuarded(t.ID, "failed", ""); ferr != nil {
			log.Printf("[goals] task %s failed to persist failed status: %v", t.ID, ferr)
		} else if won {
			go s.reconcileConcurrency()
		}
		return
	}
	for _, g := range goals {
		summary := g.Text
		if g.VulnClass != "" {
			summary = fmt.Sprintf("[%s] %s", g.VulnClass, g.Text)
		}
		s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "text", Summary: summary})
	}
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	s.engine.Run(s.ctx, t)
}

func (s *Server) occupiesConcurrencySlot(t *Task) bool {
	if t == nil {
		return false
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.Queued || lifecycle.Paused || isTerminalStatus(lifecycle.Status) {
		return false
	}
	// Deletion temporarily pauses the Engine but has not committed yet. Preserve
	// the task's slot until PostgreSQL deletion succeeds; otherwise FIFO promotion
	// during the drain window could over-admit if deletion later aborts and the
	// persisted running task is restored.
	if s.engine.IsDeleting(t.ID) {
		return true
	}
	return !s.engine.IsPaused(t.ID) && (s.engine.ReadyFor(t) || s.engine.ActiveLLMCalls(t.ID) > 0)
}

func (s *Server) runningTaskCount(excludeID string) int {
	count := 0
	for _, task := range s.m.List() {
		if task.ID != excludeID && s.occupiesConcurrencySlot(task) {
			count++
		}
	}
	return count
}

// admitTask is the single admission path for new, resumed, rerun and follow-up
// work. It atomically either starts the task or appends it to the persistent FIFO
// queue. mode is bootstrap for a freshly-created task and resume otherwise.
func (s *Server) admitTask(t *Task, mode string) (queued bool, err error) {
	return s.admitTaskWhen(t, mode, false, false, false)
}

// admitDoneTaskWithOpenGoal is the operator Resume path for a done task
// whose goal reopened after completion. The open-goal precondition is
// rechecked inside the admission UPDATE, so a goal that becomes met
// again before admission commits refuses the revive instead of
// producing a done to running to done flap.
func (s *Server) admitDoneTaskWithOpenGoal(t *Task) (queued bool, err error) {
	return s.admitTaskWhen(t, "resume", false, false, true)
}

// admitPausedTask is the task-control resume path. The paused precondition is
// checked under the same scheduler lock as admission so a concurrent pause,
// dequeue or FIFO promotion cannot leave database and Engine state divergent.
func (s *Server) admitPausedTask(t *Task) (queued bool, err error) {
	return s.admitTaskWhen(t, "resume", true, false, false)
}

func (s *Server) admitTaskWhen(t *Task, mode string, requirePaused, blockTimeoutRevive, requireOpenGoal bool) (queued bool, err error) {
	if t == nil {
		return false, fmt.Errorf("task not found")
	}
	if mode != "bootstrap" {
		mode = "resume"
	}
	unlock, err := s.lockTaskControl(t, mode)
	if err != nil {
		return false, err
	}
	defer unlock()
	if t.localPauseIncomplete {
		return false, errLocalPauseIncomplete
	}
	lifecycle := t.lifecycleSnapshot()
	if requireOpenGoal && lifecycle.Status != "done" {
		// The done check in doneWithOpenGoal ran before concMu. A delayed
		// Resume must not revive a task that has since reached timeout or
		// failed: those terminal states still refuse operator resume.
		return false, fmt.Errorf("task %s is no longer done; refresh and retry", t.ID)
	}
	if requirePaused {
		if isTerminalStatus(lifecycle.Status) {
			return false, fmt.Errorf("a terminal task cannot be resumed")
		}
		// Older sandbox failures (or a failed pause write) can leave only the
		// Engine paused. Allow explicit recovery, but never treat the FIFO
		// admission barrier as an operator-resumable pause.
		if !lifecycle.Paused && (!s.engine.IsPaused(t.ID) || lifecycle.Queued) {
			return false, fmt.Errorf("only a paused task can be resumed")
		}
		mode = s.resumeAdmissionMode(t)
	}
	wasTerminal := isTerminalStatus(lifecycle.Status)
	if s.engine.isSettling(t.ID) {
		return false, fmt.Errorf("task %s is settling and cannot be admitted", t.ID)
	}
	if blockTimeoutRevive && lifecycle.Status == "timeout" {
		return false, fmt.Errorf("task %s is timed out and cannot be revived automatically", t.ID)
	}
	if wasTerminal {
		if err := s.engine.checkPlanBudget(t.ID); err != nil {
			return false, err
		}
	}
	wasPaused := lifecycle.Paused || s.engine.IsPaused(t.ID)
	wasQueued := lifecycle.Queued
	engineWasPaused := s.engine.IsPaused(t.ID)
	enabled, limit := s.m.ConcurrencyLimit()
	ready := s.engine.ReadyFor(t)

	// Work added to a task that is already admitted only needs a wake-up. This
	// matters when the configured limit was lowered below the current running
	// count: an existing task must not suddenly mark itself queued while its
	// planner/workers are still live. Still compare-and-commit the persisted
	// status: a concurrent terminal transition must win instead of being silently
	// reported as a successful follow-up admission.
	if !wasTerminal && !wasPaused && !wasQueued && s.engine.Started(t.ID) && (!enabled || ready) {
		if err := s.m.ApplyTaskAdmission(t.ID, lifecycle.Status, lifecycle.Status, false, "resume", false, false); err != nil {
			return false, err
		}
		s.clearPausedSandboxSeen(t.ID)
		s.startAdmittedTask(t, "resume")
		return false, nil
	}

	// Preserve the original first-run mode across repeated admissions. Legacy
	// queued rows have an empty queue_mode, so infer bootstrap from their graph.
	if wasQueued {
		switch lifecycle.QueueMode {
		case "bootstrap":
			mode = "bootstrap"
		case "":
			mode = s.resumeAdmissionMode(t)
		}
	}

	readyBacklog := enabled && s.hasReadyQueuedTask(t.ID)
	atCapacity := enabled && s.runningTaskCount(t.ID) >= limit
	shouldQueue := enabled && (!ready || readyBacklog || atCapacity)

	// Install the execution barrier before reviving a terminal/paused task. Without
	// this ordering, its already-running worker loops can claim the newly-opened
	// intent in the gap between status=running and queued=true.
	if shouldQueue || wasTerminal || wasPaused || wasQueued {
		if err := s.engine.pause(t.ID, agent.Causef("queued_for_admission", "task waiting for admission to run",
			"the task is waiting on the concurrency queue or for its admission status to commit; this execution has stopped, and intents are claimed again only once it holds a run slot")); err != nil {
			// Local cleanup could not confirm the predecessor run's
			// processes stopped. Record it like an explicit Pause does
			// and refuse admission: persisting running and lifting the
			// barrier would let a successor overlap those processes.
			// The operator retries Pause to finish cleanup, then Resume.
			t.localPauseIncomplete = true
			return false, fmt.Errorf("local process cleanup incomplete; retry pause before resuming: %w", err)
		}
	}

	status := lifecycle.Status
	if wasTerminal {
		status = "running"
	}
	if err := s.m.ApplyTaskAdmission(t.ID, lifecycle.Status, status, shouldQueue, mode, wasQueued, requireOpenGoal); err != nil {
		if !engineWasPaused && !wasPaused && !wasQueued {
			s.engine.Resume(t)
		}
		return false, err
	}
	s.clearPausedSandboxSeen(t.ID)
	if wasPaused {
		// Leaving a pause credits the paused interval onto deadline_at; the
		// engine's cached deadline must follow or it still fires at the old one.
		s.engine.refreshTaskDeadline(t)
	}
	if lifecycle.Status == "timeout" && status == "running" {
		// ApplyTaskAdmission reset this timed-out run's persisted clock. Clear the
		// matching Engine gates before either parking it in FIFO or starting work;
		// otherwise the old settling flag would make every worker skip forever.
		s.engine.resetTimeoutRevival(t.ID)
	}
	if wasTerminal && status == "running" {
		// done/failed -> running: the previous run's settle state must not gate the new one.
		s.engine.resetSettledRun(t.ID)
	}
	if shouldQueue {
		// A queued task never reaches startAdmittedTask, and the queue
		// barrier does not freeze the budget: re-arm deadline coordination
		// here so a deadline that expires before dequeue still settles.
		// This matters most for terminal revivals, whose reset above
		// invalidated the predecessor coordinator. Idempotent when a
		// coordinator is already running.
		s.engine.startDeadlineCoordinator(s.ctx, t)
		if !wasQueued {
			summary := fmt.Sprintf("Queued: concurrency limit %d reached; starts automatically once a slot frees up", limit)
			switch {
			case !ready:
				summary = "Queued: no runnable LLM configuration right now; starts automatically once one is available"
			case readyBacklog:
				summary = "Queued: earlier tasks are already waiting; starts automatically in FIFO order"
			}
			s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
		}
		return true, nil
	}
	s.startAdmittedTask(t, mode)
	return false, nil
}

func (s *Server) hasReadyQueuedTask(excludeID string) bool {
	for _, task := range s.m.List() {
		lifecycle := task.lifecycleSnapshot()
		if task.ID != excludeID && lifecycle.Queued && !lifecycle.Paused && !task.localPauseIncomplete && !isTerminalStatus(lifecycle.Status) && s.engine.ReadyFor(task) {
			return true
		}
	}
	return false
}

func (s *Server) startAdmittedTask(t *Task, mode string) {
	if mode == "bootstrap" {
		if !s.engine.beginTaskOperation(t.ID) {
			return
		}
		// A first-run task may have kept the Engine pause barrier while waiting
		// in the concurrency queue. Clear it only after operation admission, or
		// startTaskEngine's first execContextFor call would return a cancelled
		// context and silently strand the dequeued task.
		if s.engine.IsPaused(t.ID) {
			s.engine.Resume(t)
		}
		go func() {
			defer s.engine.decInflight(t.ID)
			s.startTaskEngine(t)
		}()
		return
	}
	s.engine.Run(s.ctx, t)
	s.engine.Resume(t)
	// Run returns early for an already-started task. Explicitly ensure a timeout
	// coordinator exists after resume; resetTimeoutRevival cleared the completed
	// coordinator's marker and the next real call will stamp a fresh deadline.
	s.engine.startDeadlineCoordinator(s.ctx, t)
}

func (s *Server) reconcileConcurrency() {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	enabled, limit := s.m.ConcurrencyLimit()

	// A task whose provider chain becomes unavailable cannot do useful work and
	// must not reserve a limited running slot forever. Park it persistently so a
	// later profile edit/recovery can re-enter through the same FIFO path.
	if enabled {
		for _, task := range s.m.List() {
			lifecycle := task.lifecycleSnapshot()
			if lifecycle.Queued || lifecycle.Paused || s.engine.IsPaused(task.ID) || s.engine.IsDeleting(task.ID) ||
				isTerminalStatus(lifecycle.Status) || s.engine.ReadyFor(task) || s.engine.ActiveLLMCalls(task.ID) > 0 {
				continue
			}
			mode := s.resumeAdmissionMode(task)
			s.engine.Pause(task.ID, agent.Causef("llm_unavailable_queued", "LLM unavailable, task moved to the wait queue",
				"the task currently cannot resolve a runnable Planner/Worker LLM and has released its concurrency slot; it continues in queue order once the configuration recovers"))
			if err := s.m.EnqueueTask(task.ID, mode); err != nil {
				s.engine.Resume(task)
				log.Printf("[concurrency] task %s failed to enqueue due to LLM unavailability: %v", task.ID, err)
				continue
			}
			s.engine.emitActivity(task, db.Activity{Worker: "system", Kind: "text",
				Summary: "Queued: no runnable LLM configuration right now; starts automatically once one is available"})
		}
	}

	type queuedTask struct {
		task      *Task
		lifecycle taskLifecycleState
	}
	queued := []queuedTask{}
	for _, task := range s.m.List() {
		lifecycle := task.lifecycleSnapshot()
		if lifecycle.Queued && !task.localPauseIncomplete && !isTerminalStatus(lifecycle.Status) {
			queued = append(queued, queuedTask{task: task, lifecycle: lifecycle})
		}
	}
	sort.SliceStable(queued, func(i, j int) bool {
		left, right := queued[i].lifecycle.QueuedAt, queued[j].lifecycle.QueuedAt
		if left == 0 {
			left = queued[i].task.CreatedAt * int64(1e9)
		}
		if right == 0 {
			right = queued[j].task.CreatedAt * int64(1e9)
		}
		if left != right {
			return left < right
		}
		// Old rows may not have queued_at and task creation timestamps are only
		// kept to second precision in memory. Task ids are monotonic, providing a
		// deterministic oldest-first fallback for those ties.
		leftID, leftErr := strconv.ParseInt(queued[i].task.ID, 10, 64)
		rightID, rightErr := strconv.ParseInt(queued[j].task.ID, 10, 64)
		if leftErr == nil && rightErr == nil {
			return leftID < rightID
		}
		return queued[i].task.ID < queued[j].task.ID
	})
	slots := len(queued)
	if enabled {
		slots = limit - s.runningTaskCount("")
	}
	for _, entry := range queued {
		if slots <= 0 {
			break
		}
		task := entry.task
		lifecycle := task.lifecycleSnapshot()
		// Keep FIFO order, but do not consume a concurrency slot for a task
		// whose explicit chain/global provider is unavailable. It will be retried
		// after the user configures or resets its LLM chain.
		if lifecycle.Paused || (enabled && !s.engine.ReadyFor(task)) {
			continue
		}
		mode := lifecycle.QueueMode
		if mode != "bootstrap" && mode != "resume" {
			mode = s.resumeAdmissionMode(task)
		}
		if mode != "bootstrap" {
			mode = "resume"
		}
		if !s.engine.beginTaskOperation(task.ID) {
			continue
		}
		if err := s.m.ApplyTaskAdmission(task.ID, lifecycle.Status, lifecycle.Status, false, mode, false, false); err != nil {
			s.engine.decInflight(task.ID)
			continue
		}
		s.startAdmittedTask(task, mode)
		s.engine.decInflight(task.ID)
		slots--
	}
}

// reviveTask brings a stopped task back to running: pull a terminal state (done/failed/timeout) back to running,
// lift the pause, and (re)start the engine loop + wake it. A task already running and not paused: only one Notify
// inside Run, nearly side-effect free. Used by "main agent set_goals adds a goal" and "rerun a blocked intent".
//
// Why revival must be explicit: the terminal-state gate of the planner/worker loops (engine.go)
// swallows ordinary notifies — graph edits + Notify cannot wake a task judged complete; after a restart its goroutine may be gone, hence Run.
func (s *Server) reviveTask(t *Task) {
	if t == nil {
		return
	}
	if _, err := s.admitTask(t, "resume"); err != nil {
		log.Printf("[revive] task %s failed to revive: %v", t.ID, err)
	}
}

// reviveTaskFromAgent is the automatic revival callback for agent tools
// (set_goals / add_intent via orchestration or mainagent). Unlike explicit UI
// actions, it refuses to pull a timed-out task back to running, and shares the
// in-flight settlement and run-budget exhaustion guards inside admitTaskWhen.
func (s *Server) reviveTaskFromAgent(t *Task) {
	if t == nil {
		return
	}
	if _, err := s.admitTaskWhen(t, "resume", false, true, false); err != nil {
		log.Printf("[revive] task %s skipped automatic agent revival: %v", t.ID, err)
	}
}

// createGoals materializes the goal node(s) under the task root (rel objective)
// through the LLM Goal Decomposer's structured set_goals tool call. It returns an
// explicit error if the task has no goal or if the decomposer fails to submit at
// least one non-empty goal via a structured tool call (including after its single
// strict retry) — empty goals or raw fallbacks are never materialized.
// emit, when non-nil, is forwarded to DecomposeGoals so LLM steps are visible in the UI.
func (s *Server) createGoals(ctx context.Context, t *Task, emit func(db.Activity)) ([]goalSpec, error) {
	if t == nil {
		return nil, fmt.Errorf("task is nil")
	}
	if strings.TrimSpace(t.Goal) == "" {
		return nil, fmt.Errorf("task %s has empty goal", t.ID)
	}
	// Use the SAME LLM the task runs on (its pinned profile, else the active profile),
	// NOT agent.FromEnv() — the LLM is configured via the UI (DB profile), not env vars.
	var as *db.AssetStore
	if s.m != nil {
		as = s.m.Assets()
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	s.engine.BeginLLMCall(t.ID)
	goalRuntime := s.agentsForTask(t).runtime
	decomposed, err := agent.DecomposeGoalsWithProvider(ctx, goalRuntime, s.m.dir, t.Goal, t.Description, as, t.Store, taskID, goalRuntime.nonStreaming(), goalRuntime.maxTokens(), ssrfVerificationGuidance(s.m.pg), emit)
	s.engine.EndLLMCall(t.ID)
	if err != nil {
		if errors.Is(err, agent.ErrGoalDecompositionNoProvider) {
			// No LLM provider is configured yet: preserve the pre-existing fallback
			// so the task gets a single raw goal node linked to its origin fact and
			// stays alive until an LLM is configured. Structured contract failures
			// from an actual model remain strict and fail the task.
			g := strings.TrimSpace(t.Goal)
			log.Printf("[goals] task %s: no LLM provider configured, seeding raw goal as a single goal", t.ID)
			origin, _ := t.Store.OriginFactID()
			id, addErr := t.Store.AddNode(db.KindGoal, map[string]any{"text": g}, 0, "open", "system", nil)
			if addErr != nil {
				return nil, fmt.Errorf("seed raw goal: %w", addErr)
			}
			if origin > 0 && id > 0 {
				_ = t.Store.Link(origin, db.RelSpawns, id) // goal descends from the task root (origin fact)
			}
			return []goalSpec{{Text: g}}, nil
		}
		return nil, err
	}
	var specs []goalSpec
	for _, g := range decomposed {
		if text := strings.TrimSpace(g.Text); text != "" {
			specs = append(specs, goalSpec{Text: text, VulnClass: strings.TrimSpace(g.VulnClass)})
		}
	}
	if len(specs) == 0 {
		return nil, fmt.Errorf("goal decomposition produced no valid goals")
	}
	return specs, nil
}
