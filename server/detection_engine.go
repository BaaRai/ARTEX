package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/detect"
)

// The detection processing engine (issue #94): bounded model steps in server code, no tool loop, no tools. The
// model is called only to reconstruct the attack and to write Sigma; everything else (context, routing, input
// selection, checking, validation, recording) is code. What the model writes can choose neither the finding, nor
// a query, a window, a number of calls or a data source: the shapes have no such field, unknown fields are
// rejected, and the worker passes the run id. Detection results never flow back into the planner or workers.

const (
	detectionModeEnv        = "ARTEX_DETECTION"
	detectionConcurrencyEnv = "ARTEX_DETECTION_CONCURRENCY"
	detectionRunTimeoutDef  = 10 * time.Minute
	detectionPollDef        = 5 * time.Second
	detectionSweepDef       = 60 * time.Second
	detectionBaseCalls      = 2 * detect.MaxModelCallsPerStep
)

var errDetectionRunTimeout = errors.New("detection run timed out")

// detectionFailText is the fixed English sentence stored in the run's error column for an end code. It never
// carries provider, model or target text.
var detectionFailText = map[string]string{
	"input_error":           "The finding's input could not be read or does not fit the input budget.",
	"no_profile":            "No usable model profile was available for the detection run.",
	"profile_proxy_refused": "The model profile routes through the traffic recording proxy and was refused.",
	"provider_error":        "The model provider returned an error.",
	"model_output_invalid":  "The model's answer did not match the required shape after one re-ask.",
	"model_timeout":         "A model call exceeded its time limit.",
	"run_timeout":           "The detection run exceeded its time limit.",
	"record_error":          "The result of the run could not be recorded.",
	"worker_panic":          "The detection worker failed unexpectedly.",
	"model_budget":          "The run reached its limit of model calls.",
}

// detectionEngine runs the queue. Its fields are set by newDetectionEngine and may be replaced by tests (the
// model, the profile resolver, the loader, the frame, the validator and the timeouts).
type detectionEngine struct {
	s  *Server
	pg *db.DB

	enabled     bool
	concurrency int

	callTimeout time.Duration
	runTimeout  time.Duration
	pollEvery   time.Duration
	sweepEvery  time.Duration

	validator      detect.Validator // nil: no workspace is configured, every rule stays unvalidated
	providerFor    func(profileID int64) (llm.Provider, agent.Config, bool)
	resolveProfile func(taskID *int64) (int64, error)
	loader         detectionLoader
	newFrame       func() detect.Framer
	recordingProxy func() string

	wake chan struct{}
	wg   sync.WaitGroup

	mu      sync.Mutex
	cancels map[int64]context.CancelCauseFunc
}

// detectionEnabled reads the switch: ARTEX_DETECTION=on (default off).
func detectionEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(detectionModeEnv))) {
	case "on", "1", "true", "yes":
		return true
	}
	return false
}

func detectionConcurrency() int {
	n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(detectionConcurrencyEnv)))
	if err != nil || n < 1 || n > 4 {
		return 2
	}
	return n
}

func newDetectionEngine(s *Server) *detectionEngine {
	e := &detectionEngine{
		s: s, pg: s.m.pg, enabled: detectionEnabled(), concurrency: detectionConcurrency(),
		callTimeout: detectionCallTimeoutDef, runTimeout: detectionRunTimeoutDef, pollEvery: detectionPollDef, sweepEvery: detectionSweepDef,
		providerFor: s.providerForProfile,
		newFrame:    func() detect.Framer { return agent.NewDataFrame("detection") },
		cancels:     map[int64]context.CancelCauseFunc{},
	}
	e.wake = make(chan struct{}, 4)
	e.loader = serverDetectionLoader{s: s}
	e.recordingProxy = func() string { return s.recordingProxyAddr }
	e.resolveProfile = e.defaultProfile
	return e
}

// start launches the workers and the sweeper, tied to ctx. Without the switch nothing is started.
func (e *detectionEngine) start(ctx context.Context) {
	if !e.enabled {
		return
	}
	for i := 0; i < e.concurrency; i++ {
		e.wg.Add(1)
		go e.worker(ctx)
	}
	e.wg.Add(1)
	go e.sweeper(ctx)
	e.notify()
}

func (e *detectionEngine) notify() {
	for i := 0; i < e.concurrency; i++ {
		select {
		case e.wake <- struct{}{}:
		default:
			return
		}
	}
}

func (e *detectionEngine) worker(ctx context.Context) {
	defer e.wg.Done()
	t := time.NewTicker(e.pollEvery)
	defer t.Stop()
	for {
		for ctx.Err() == nil && e.runOne(ctx) {
		}
		select {
		case <-ctx.Done():
			return
		case <-e.wake:
		case <-t.C:
		}
	}
}

func (e *detectionEngine) sweeper(ctx context.Context) {
	defer e.wg.Done()
	t := time.NewTicker(e.sweepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n, err := e.pg.SweepFindingDetections(ctx, db.DetectionSweepDeadline); err != nil {
				log.Printf("[detect] sweep failed")
			} else if n > 0 {
				log.Printf("[detect] sweep failed %d run(s) with code=deadline", n)
			}
		}
	}
}

// runOne claims and executes one run. It reports whether it claimed one.
func (e *detectionEngine) runOne(ctx context.Context) bool {
	c, err := e.pg.ClaimFindingDetectionCapped(ctx, detectionAutoMax(e.pg))
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[detect] claim failed")
		}
		return false
	}
	if c == nil {
		return false
	}
	e.execute(ctx, c)
	return true
}

// Stop cancels the model work of a run on this server, after the stop route changed the row.
func (e *detectionEngine) Stop(id int64) {
	e.mu.Lock()
	cancel := e.cancels[id]
	e.mu.Unlock()
	if cancel != nil {
		cancel(errDetectionStopped)
	}
}

// execute runs one claimed run inside recover(): a panic ends the run failed with end_code worker_panic and the
// worker goes on.
func (e *detectionEngine) execute(parent context.Context, c *db.ClaimedDetection) {
	runCtx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	e.mu.Lock()
	e.cancels[c.ID] = cancel
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		delete(e.cancels, c.ID)
		e.mu.Unlock()
	}()
	runCtx, tcancel := context.WithTimeoutCause(runCtx, e.runTimeout, errDetectionRunTimeout)
	defer tcancel()
	defer func() {
		if rec := recover(); rec != nil {
			// The stack, never the panic value or any request text.
			log.Printf("[detect] run=%d worker panic\n%s", c.ID, debug.Stack())
			e.finishFailed(c.ID, "worker_panic")
		}
	}()
	e.run(runCtx, c)
}

// finishFailed ends a run as failed with the fixed sentence of its code. A run that is no longer running (stopped,
// deleted) is left alone.
func (e *detectionEngine) finishFailed(id int64, code string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	text := detectionFailText[code]
	if text == "" {
		text = "The detection run failed."
	}
	err := e.pg.FinishFindingDetection(ctx, id, db.DetectionFinish{Status: "failed", EndCode: code, Error: text})
	switch {
	case err == nil:
		log.Printf("[detect] run=%d failed code=%s", id, code)
	case errors.Is(err, db.ErrDetectionNotRunning):
	default:
		log.Printf("[detect] run=%d could not be recorded as failed", id)
	}
}

// defaultProfile resolves the model profile: the setting detection_llm_profile_id, then the task's profile, then
// the active profile.
func (e *detectionEngine) defaultProfile(taskID *int64) (int64, error) {
	usable := func(id int64) bool { _, _, ok := e.providerFor(id); return ok }
	if v, ok, _ := e.pg.GetSetting("detection_llm_profile_id"); ok {
		if id, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && id > 0 && usable(id) {
			return id, nil
		}
	}
	if taskID != nil {
		if t, err := e.pg.GetTask(*taskID); err == nil && t != nil {
			for _, p := range []*int64{t.ActiveLLMProfileID, t.LLMProfileID} {
				if p != nil && usable(*p) {
					return *p, nil
				}
			}
		}
	}
	if p, err := e.pg.ActiveProfile(); err == nil && p != nil && usable(p.ID) {
		return p.ID, nil
	}
	return 0, failure("no_profile")
}

// ---- one run --------------------------------------------------------------------------------------------------

type detectionRun struct {
	e       *detectionEngine
	ctx     context.Context
	id      int64
	notes   string
	snap    *detect.Snapshot
	taskID  string
	calls   int
	maxCall int
	repairs int // repair rounds used by the whole run (at most detect.MaxRepairRounds)

	// The variant step (issue #96) has its own two calls, reserved only when the routing lists a native format, so
	// repairs cannot use them up and a run without a native route makes no extra call.
	variantReserve int
	inVariants     bool
	attemptBase    int // added to the attempt number the run log shows for the step in progress
	budget         int // the input budget in bytes of one model message, from the profile's window
}

// run executes the steps of one run. Every error path ends in a documented state; a run that was stopped or
// deleted ends quietly.
func (e *detectionEngine) run(ctx context.Context, c *db.ClaimedDetection) {
	r := &detectionRun{e: e, ctx: ctx, id: c.ID, notes: c.Notes, maxCall: detectionBaseCalls}
	if e.validator != nil {
		r.maxCall += detect.MaxRepairRounds * detect.MaxModelCallsPerStep
	}
	err := r.execute(c)
	if err == nil {
		return
	}
	r.end(err)
}

// end turns an error into the documented end state.
func (r *detectionRun) end(err error) {
	if errors.Is(err, errDetectionStopped) || errors.Is(err, db.ErrDetectionNotRunning) {
		return
	}
	if ctxErr := r.ctx.Err(); ctxErr != nil && !isFailure(err) {
		if errors.Is(context.Cause(r.ctx), errDetectionRunTimeout) {
			r.e.finishFailed(r.id, "run_timeout")
		}
		return // stop or shutdown: the row is already stopped, or recovery stops it at the next start
	}
	if code, ok := failureCode(err); ok {
		r.e.finishFailed(r.id, code)
		return
	}
	log.Printf("[detect] run=%d failed code=record_error", r.id)
	r.e.finishFailed(r.id, "record_error")
}

func isFailure(err error) bool { _, ok := failureCode(err); return ok }

// timedOut maps a context error of the run to the right end: the run timeout is a failure, anything else a quiet end.
func (r *detectionRun) ctxFailure(err error) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		if errors.Is(context.Cause(r.ctx), errDetectionRunTimeout) {
			return failure("run_timeout")
		}
		return errDetectionStopped
	}
	return err
}

func (r *detectionRun) logStep(step string, attempt int, status, code, callID string, in, out int, started time.Time) error {
	return r.e.pg.AppendDetectionStep(context.Background(), r.id, db.DetectionStep{
		Step: step, Attempt: attempt, Status: status, Code: code, CallID: callID,
		InputBytes: in, OutputBytes: out, StartedAt: started, DurationMS: int(time.Since(started) / time.Millisecond)})
}

func (r *detectionRun) execute(c *db.ClaimedDetection) error {
	e := r.e
	started := time.Now()
	snap, err := detect.DecodeSnapshot(c.Snapshot)
	if err != nil {
		_ = r.logStep("context", 1, "failed", "input_error", "", 0, 0, started)
		return failure("input_error")
	}
	r.snap = snap
	if snap.Finding.TaskID != nil {
		r.taskID = strconv.FormatInt(*snap.Finding.TaskID, 10)
	}

	// 1. context (code): routing, selected input, manifest.
	profileID, err := e.resolveProfile(snap.Finding.TaskID)
	if err != nil {
		_ = r.logStep("context", 1, "failed", "no_profile", "", 0, 0, started)
		return failure("no_profile")
	}
	_, cfg, ok := e.providerFor(profileID)
	if !ok {
		_ = r.logStep("context", 1, "failed", "no_profile", "", 0, 0, started)
		return failure("no_profile")
	}
	in, err := e.loader.Load(r.ctx, snap, c.Notes)
	if err != nil {
		_ = r.logStep("context", 1, "failed", "input_error", "", 0, 0, started)
		return r.ctxOr(err, failure("input_error"))
	}
	window := cfg.CompactionWindow()
	frame := e.newFrame()
	r.budget = detect.Budget(window)
	budget := detect.Budget(window) - detect.PromptOverhead(in.Routing, in.Notes, frame)
	if budget < 0 {
		budget = 0
	}
	sel, man, err := detect.Select(in, budget, window, frame)
	if man.Items != nil {
		if mErr := e.pg.SetDetectionManifest(context.Background(), r.id, man.JSON()); mErr != nil && errors.Is(mErr, db.ErrDetectionNotRunning) {
			return mErr
		}
	}
	if err != nil {
		_ = r.logStep("context", 1, "failed", "input_error", "", man.RenderedBytes, 0, started)
		return failure("input_error")
	}
	if err := r.logStep("context", 1, "ok", "", "", man.RenderedBytes, 0, started); err != nil {
		return err
	}
	routing := in.Routing
	if routing.HasNativeRoute() {
		r.variantReserve = detect.MaxModelCallsPerStep
	}

	// 2. reconstruct (model).
	rv, err := r.ask("reconstruct", detect.SystemReconstruct, func() string {
		return detect.ReconstructUser(sel, routing, e.newFrame())
	}, detectionMaxTokensReason, func(text string) (any, error) { return detect.ParseR(text, sel.Labels()) })
	if err != nil {
		return err
	}
	shapeR := rv.(*detect.ShapeR)
	supported := map[string]bool{}
	for _, st := range detect.Stages {
		supported[st] = shapeR.Stages[st].Supported
	}
	if !shapeR.AnyStageSupported() {
		_ = r.logStep("synthesise", 1, "skipped", "no_stage_supported", "", 0, 0, time.Now())
		return r.record(shapeR, nil, nil, variantResult{})
	}

	// 3. synthesise (model).
	sv, err := r.ask("synthesise", detect.SystemSynthesise, func() string {
		return detect.SynthesiseUser(shapeR, routing, c.Notes, e.newFrame())
	}, detectionMaxTokensSynth, func(text string) (any, error) {
		return detect.ParseS(text, detect.SContext{Routing: routing, Supported: supported})
	})
	if err != nil {
		return err
	}
	res := sv.(*detect.SResult)
	var final []detect.FinalRule
	for _, rule := range res.Rules {
		final = append(final, detect.FinalRule{Rule: rule, Validation: detect.StateUnvalidated})
	}

	// 4-6. compile, validate, repair.
	if err := r.validate(final); err != nil {
		return err
	}
	for _, d := range res.Dropped {
		final = append(final, detect.FinalRule{Rule: d.Rule, Validation: detect.StateSyntaxError, DropCode: d.Code})
	}

	// 7. native variants (model), derived from the Sigma rules that passed the check and the validation step.
	vr, err := r.variants(shapeR, routing, final)
	if err != nil {
		return err
	}
	return r.record(shapeR, final, res.Skipped, vr)
}

func (r *detectionRun) ctxOr(err, fallback error) error {
	if r.ctx.Err() != nil {
		return r.ctxFailure(r.ctx.Err())
	}
	return fallback
}

// ask runs one model step: one call and at most one re-ask on an envelope-level rejection. The re-ask carries the
// reason code and the field path from a fixed list, never the model's previous answer.
func (r *detectionRun) ask(step, system string, user func() string, maxTokens int, parse func(string) (any, error)) (any, error) {
	var code, path string
	for attempt := 1; attempt <= detect.MaxModelCallsPerStep; attempt++ {
		u := user()
		if attempt > 1 {
			u += detect.ReaskLine(code, path)
		}
		started := time.Now()
		ans, err := r.call(step, attempt, system, u, maxTokens)
		if err != nil {
			if fc, ok := failureCode(err); ok {
				_ = r.logStep(step, attempt+r.attemptBase, "failed", fc, "", len(system)+len(u), 0, started)
			}
			return nil, err
		}
		var val any
		var perr error
		switch {
		case strings.TrimSpace(ans.Text) == "":
			perr = &detect.ParseError{Code: "empty"}
		case ans.Stop == detectionStopMaxTokens:
			perr = &detect.ParseError{Code: "truncated"}
		default:
			val, perr = parse(ans.Text)
		}
		if perr == nil {
			if err := r.logStep(step, attempt+r.attemptBase, "ok", "", ans.CallID, len(system)+len(u), len(ans.Text), started); err != nil {
				return nil, err
			}
			return val, nil
		}
		var pe *detect.ParseError
		if !errors.As(perr, &pe) {
			pe = &detect.ParseError{Code: "not_json"}
		}
		code, path = pe.Code, pe.Path
		if err := r.logStep(step, attempt+r.attemptBase, "failed", code, ans.CallID, len(system)+len(u), len(ans.Text), started); err != nil {
			return nil, err
		}
	}
	return nil, failure("model_output_invalid")
}

// call makes one model call within the run's budget. A stopped run makes no further call.
func (r *detectionRun) call(step string, attempt int, system, user string, maxTokens int) (detectionAnswer, error) {
	e := r.e
	if err := r.ctx.Err(); err != nil {
		return detectionAnswer{}, r.ctxFailure(err)
	}
	status, ok, err := e.pg.DetectionRunStatus(r.ctx, r.id)
	if err != nil {
		return detectionAnswer{}, r.ctxOr(err, failure("record_error"))
	}
	if !ok || status != "running" {
		return detectionAnswer{}, errDetectionStopped
	}
	limit := r.maxCall
	if r.inVariants {
		limit += r.variantReserve
	}
	if r.calls >= limit {
		return detectionAnswer{}, failure("model_budget")
	}
	r.calls++
	profileID, err := e.resolveProfile(r.snap.Finding.TaskID)
	if err != nil {
		return detectionAnswer{}, failure("no_profile")
	}
	ans, err := e.complete(r.ctx, detectionCall{profileID: profileID, taskID: r.taskID, round: r.calls, maxTokens: maxTokens, system: system, user: user})
	if err != nil {
		if _, ok := failureCode(err); ok {
			return detectionAnswer{}, err
		}
		return detectionAnswer{}, r.ctxFailure(err)
	}
	return ans, nil
}

// validate compiles and validates each rule through the Validator, and repairs a rule at most
// detect.MaxRepairRounds times, only on a syntax error or no hit in the attack window. Without a Validator (no
// workspace configured) both steps are logged as skipped and every rule stays unvalidated.
func (r *detectionRun) validate(rules []detect.FinalRule) error {
	if len(rules) == 0 {
		return nil
	}
	if r.e.validator == nil {
		now := time.Now()
		_ = r.logStep("compile", 1, "skipped", "no_workspace", "", 0, 0, now)
		_ = r.logStep("validate", 1, "skipped", "no_workspace", "", 0, 0, now)
		for i := range rules {
			rules[i].Detail = json.RawMessage(`{"reason":"no_workspace"}`)
		}
		return nil
	}
	win, hasWin := detect.Window(r.snap.Traffic)
	for i := range rules {
		fr := &rules[i]
		for round := 0; ; round++ {
			started := time.Now()
			res, err := r.e.validator.Validate(r.ctx, detect.ValidateRequest{RunID: r.id, Stage: fr.Rule.Stage, DataSource: fr.Rule.DataSource,
				Technology: fr.Rule.Technology, Sigma: fr.Rule.Sigma, Window: win, HasWindow: hasWin})
			if err != nil {
				if r.ctx.Err() != nil {
					return r.ctxFailure(r.ctx.Err())
				}
				_ = r.logStep("validate", round+1, "failed", "validator_error", "", len(fr.Rule.Sigma), 0, started)
				fr.Validation = detect.StateInconclusive
				break
			}
			cstatus, ccode := "ok", ""
			if res.State == detect.StateSyntaxError {
				cstatus, ccode = "failed", "syntax_error"
			}
			_ = r.logStep("compile", round+1, cstatus, ccode, "", len(fr.Rule.Sigma), 0, started)
			vstatus := "ok"
			if res.State == detect.StateSyntaxError {
				vstatus = "skipped"
			}
			_ = r.logStep("validate", round+1, vstatus, res.State, "", len(fr.Rule.Sigma), 0, started)
			fr.Validation, fr.PositiveHits, fr.BaselineHits, fr.Detail = res.State, res.PositiveHits, res.BaselineHits, res.Detail
			if !res.Repairable() || r.repairs >= detect.MaxRepairRounds || r.calls >= r.maxCall {
				break
			}
			r.repairs++
			repaired, giveUp, err := r.repair(fr, res, round+1)
			if err != nil {
				return err
			}
			if giveUp {
				if res.State == detect.StateNoHit {
					fr.Validation = detect.StateTelemetryGap
				}
				break
			}
			if repaired == nil {
				break // the repair answer was invalid twice: the rule keeps its last verdict
			}
			fr.Rule.Sigma, fr.Repairs = repaired.Sigma, fr.Repairs+1
		}
	}
	return nil
}

// repair asks the model to repair one rule. The repaired rule must keep the stage, data source, technology and
// logsource of the original: the route list the answer is checked against has that one entry.
func (r *detectionRun) repair(fr *detect.FinalRule, res detect.ValidateResult, round int) (rule *detect.SRule, giveUp bool, err error) {
	orig := fr.Rule
	only := detect.Routing{Routes: []detect.Route{{Technology: orig.Technology, DataSource: orig.DataSource}}}
	reason := res.State
	detail := res.Message
	v, err := r.ask("repair", detect.SystemRepair, func() string {
		return detect.RepairUser(orig, reason, detail, r.e.newFrame())
	}, detectionMaxTokensSynth, func(text string) (any, error) {
		return detect.ParseS(text, detect.SContext{Routing: only, Supported: map[string]bool{orig.Stage: true}, OnlyStage: orig.Stage})
	})
	if err != nil {
		if code, ok := failureCode(err); ok && (code == "model_output_invalid" || code == "model_budget") {
			return nil, false, nil // the rule keeps its last verdict; nothing recorded so far is lost
		}
		return nil, false, err
	}
	out := v.(*detect.SResult)
	if len(out.Rules) == 1 {
		x := out.Rules[0]
		x.Stage, x.DataSource, x.Technology = orig.Stage, orig.DataSource, orig.Technology
		return &x, false, nil
	}
	if len(out.Skipped) == 1 {
		return nil, true, nil
	}
	return nil, false, nil
}

// record is step 7: rules, stage report, outcome and summary in one transaction, all computed by code.
func (r *detectionRun) record(shapeR *detect.ShapeR, rules []detect.FinalRule, skipped []detect.SSkip, vr variantResult) error {
	started := time.Now()
	// The outcome, the stage report and the counts are those of the Sigma rules: a native variant is never
	// validated and is not part of any of them.
	report := detect.BuildReport(shapeR, rules, skipped)
	outcome := detect.Outcome(rules)
	summary := detect.Summary(outcome, report, rules) + vr.summary()
	reportJSON, err := json.Marshal(report)
	if err != nil {
		return failure("record_error")
	}
	var inputs []db.DetectionRuleInput
	bytes := 0
	position := map[int]int{} // index of a final rule -> its 1-based position among the inputs
	for i, fr := range rules {
		in, ok := toRuleInput(fr, shapeR)
		if !ok {
			continue
		}
		bytes += len(in.Body)
		inputs = append(inputs, in)
		position[i] = len(inputs)
	}
	sigmaInputs := len(inputs)
	for _, v := range vr.list {
		pos, ok := position[v.parent]
		if !ok {
			continue
		}
		in := toVariantInput(v.rule, inputs[pos-1])
		in.ParentRef = pos
		bytes += len(in.Body)
		inputs = append(inputs, in)
	}
	if err := r.logStep("record", 1, "ok", "", "", bytes, len(reportJSON), started); err != nil {
		return err
	}
	finish := db.DetectionFinish{Status: "completed", Outcome: outcome, Summary: summary, StageReport: reportJSON, Rules: inputs}
	err = r.e.pg.FinishFindingDetection(context.Background(), r.id, finish)
	if err != nil && len(inputs) > sigmaInputs && isVariantRefusal(err) {
		// The database refused a variant (a defect, the variants were checked before): the Sigma rules are
		// still the run's result, so they are recorded without them.
		log.Printf("[detect] run=%d variants refused by the database; recording the Sigma rules only", r.id)
		finish.Rules = inputs[:sigmaInputs]
		finish.Summary = detect.Summary(outcome, report, rules) + " Native variants could not be recorded."
		err = r.e.pg.FinishFindingDetection(context.Background(), r.id, finish)
	}
	if err != nil {
		if errors.Is(err, db.ErrDetectionNotRunning) {
			return err
		}
		log.Printf("[detect] run=%d record failed", r.id)
		_ = r.logStep("record", 2, "failed", "record_error", "", bytes, 0, started)
		return failure("record_error")
	}
	log.Printf("[detect] run=%d completed outcome=%s rules=%d calls=%d", r.id, outcome, len(inputs), r.calls)
	return nil
}

// toRuleInput turns a final rule into a stored row. A dropped rule is stored as syntax_error only when its Sigma
// text is within the size cap; otherwise it is only counted in the stage report.
func toRuleInput(fr detect.FinalRule, shapeR *detect.ShapeR) (db.DetectionRuleInput, bool) {
	rule := fr.Rule
	if len(rule.Sigma) == 0 || len(rule.Sigma) > detect.MaxSigmaBytes {
		return db.DetectionRuleInput{}, false
	}
	techniques := rule.AttackTechniques
	if len(techniques) == 0 && shapeR != nil {
		techniques = shapeR.AttackTechniques
	}
	cov := "covers: " + rule.Covers + "\ndoes not cover: " + rule.DoesNotCover
	if len(cov) > 2048 {
		cov, _ = cutDetectionText(cov, 2048)
	}
	in := db.DetectionRuleInput{Stage: rule.Stage, Format: "sigma", DataSource: rule.DataSource, Technology: rule.Technology,
		AttackTechniques: techniques, Title: rule.Title, Body: rule.Sigma, Coverage: cov, Validation: fr.Validation,
		PositiveHits: fr.PositiveHits, BaselineHits: fr.BaselineHits, ValidationDetail: fr.Detail}
	if fr.DropCode != "" {
		in.Validation = detect.StateSyntaxError
		in.Coverage = ""
		raw, _ := json.Marshal(map[string]string{"code": fr.DropCode})
		in.ValidationDetail = raw
	}
	if len(in.Title) > 300 {
		in.Title, _ = cutDetectionText(in.Title, 300)
	}
	return in, true
}

// toVariantInput is the stored row of a native variant: it inherits the stage, route and techniques of the Sigma
// row it hangs under, and is never validated.
func toVariantInput(v detect.VRule, parent db.DetectionRuleInput) db.DetectionRuleInput {
	title := v.Title
	if len(title) > 300 {
		title, _ = cutDetectionText(title, 300)
	}
	return db.DetectionRuleInput{Stage: parent.Stage, Format: v.Format, DataSource: parent.DataSource, Technology: parent.Technology,
		AttackTechniques: parent.AttackTechniques, Title: title, Body: v.Body,
		Coverage:         detectionCoverage(detect.SRule{Covers: v.Covers, DoesNotCover: v.DoesNotCover}),
		Validation:       detect.StateUnvalidated,
		ValidationDetail: json.RawMessage(`{"reason":"native_variant_not_validated"}`)}
}

func isVariantRefusal(err error) bool {
	for _, e := range []error{db.ErrVariantInvalid, db.ErrVariantNoParent, db.ErrVariantParent, db.ErrVariantRoute, db.ErrVariantTwice} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// ---- native variants (issue #96) ---------------------------------------------------------------------------------

// finalVariant is a variant that passed the check: the index of its Sigma rule among the run's final rules.
type finalVariant struct {
	parent int
	rule   detect.VRule
}

// variantResult is what the variant step hands to the record step.
type variantResult struct {
	list     []finalVariant
	dropped  int
	degraded bool // the step failed after the Sigma rules were accepted; they are recorded without variants
}

func (v variantResult) summary() string {
	s := detect.VariantSummary(len(v.list), v.dropped)
	if v.degraded {
		s += " Native variants could not be produced."
	}
	return s
}

// variants is the bounded model step of native variants: one call and at most one re-ask, no tools. Its input is
// the Sigma rules that passed the server check and the validation step (a rejected rule is no parent) and the parsed
// reconstruction, each framed as data; no traffic, trace or finding text. Only a rule whose route lists a native
// format takes part, and a run with none makes no call. Its failures degrade (the Sigma rules are recorded without
// variants); only a stop or the run timeout end the run.
func (r *detectionRun) variants(shapeR *detect.ShapeR, routing detect.Routing, final []detect.FinalRule) (variantResult, error) {
	var parents []detect.VParent
	var index []int
	valid := 0
	for i, fr := range final {
		if fr.DropCode != "" || fr.Validation == detect.StateSyntaxError {
			continue
		}
		valid++
		if len(routing.VariantFormats(fr.Rule.Technology, fr.Rule.DataSource)) == 0 {
			continue
		}
		parents = append(parents, detect.VParent{Label: "r" + strconv.Itoa(len(parents)+1), Stage: fr.Rule.Stage, Technology: fr.Rule.Technology,
			DataSource: fr.Rule.DataSource, Sigma: fr.Rule.Sigma})
		index = append(index, i)
	}
	if len(parents) == 0 {
		if valid > 0 {
			_ = r.logStep("synthesise", 1+detect.MaxModelCallsPerStep, "skipped", "no_native_format", "", 0, 0, time.Now())
		}
		return variantResult{}, nil
	}
	r.inVariants, r.attemptBase = true, detect.MaxModelCallsPerStep
	defer func() { r.inVariants, r.attemptBase = false, 0 }()
	// The message is kept within the input budget like the others: the reconstruction goes first, then the last rules.
	fitted, parents := detect.FitVariantInput(shapeR, parents, routing, r.e.newFrame(), r.budget)
	if len(parents) == 0 {
		return variantResult{}, nil
	}
	v, err := r.ask("synthesise", detect.SystemVariants, func() string {
		return detect.VariantsUser(fitted, parents, routing, r.e.newFrame())
	}, detectionMaxTokensSynth, func(text string) (any, error) { return detect.ParseV(text, parents, routing) })
	if err != nil {
		if errors.Is(err, errDetectionStopped) || errors.Is(err, db.ErrDetectionNotRunning) {
			return variantResult{}, err
		}
		if r.ctx.Err() != nil {
			return variantResult{}, r.ctxFailure(r.ctx.Err())
		}
		if code, ok := failureCode(err); ok && code != "run_timeout" {
			return variantResult{degraded: true}, nil
		}
		return variantResult{}, err
	}
	res := v.(*detect.VResult)
	labelIndex := map[string]int{}
	for k, p := range parents {
		labelIndex[p.Label] = index[k]
	}
	out := variantResult{dropped: len(res.Dropped)}
	for _, x := range res.Variants {
		out.list = append(out.list, finalVariant{parent: labelIndex[x.Rule], rule: x})
	}
	return out, nil
}
