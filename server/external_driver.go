package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/redact"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/harness"
)

// The external-driver lane: a task created with "driver": "external" runs no
// planner and no worker model. An outside agent (an operator's tool, holding an
// operator token like every route, and the task's own driver token) makes the
// task's tool calls one at a time through POST /api/tasks/{id}/driver/call,
// and each call passes what a call of
// ARTEX's own worker passes: the task's guard (built-in deny rules, the
// operator's intercept rules, the target gate, the stateful guard, the audit
// ring), the task's sandbox with its operator-approved scope and block rules,
// and the task activity stream. Nothing here waits for an operator: an ask or
// an unpinned target opens its approval request and the call answers
// "pending"; the caller repeats the call after the decision.

const (
	// driverWorkerName names the lane in activity, approvals and audit rows.
	driverWorkerName = "external-driver"
	// driverIntentOrigin marks the one intent node the lane's calls belong to.
	driverIntentOrigin = "external"
	// maxDriverCallBody bounds the request body of one call.
	maxDriverCallBody = 1 << 20
	// maxDriverCallDuration bounds one call; the sandbox runner allows longer
	// commands, the lane does not.
	maxDriverCallDuration = 10 * time.Minute
	// driverTokenHeader carries the task's driver token on every call, besides
	// the operator's Authorization.
	driverTokenHeader = "X-Artex-Driver-Token"
	// driverTokenPrefix marks a driver token, so a scanner or a log reader can
	// tell one from an operator token.
	driverTokenPrefix = "artexdrv_"
)

var (
	// driverIntentMu serializes the creation of a task's driver intent. The
	// per-task call slot (driverCallSlots) already admits one call per task;
	// this covers driverIntent's other callers.
	driverIntentMu sync.Mutex
	// driverCallSlots holds one entry per task with a driver call in flight:
	// a second call on the task answers 409 busy, and the guard state of the
	// call (the stateful guard's intent, the approval it holds) is released only
	// by that call, after its tool returned.
	driverCallSlots sync.Map // task id -> struct{}

	errDriverCallerGone   = errors.New("the external-driver caller closed the request")
	errDriverCallTimedOut = errors.New("the external-driver call ran past its time limit")

	// driverHookRunner is the hook chain a driver call runs through: the task's
	// own guard. Tests wrap it.
	driverHookRunner = func(t *Task) harness.HookRunner { return t.Guard.Hooks() }
)

// newDriverToken returns a fresh driver token for an external-driver task and
// the hash that is stored. The token is shown once, in the create response.
func newDriverToken() (token, hash string, err error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", "", err
	}
	token = driverTokenPrefix + hex.EncodeToString(b[:])
	return token, db.DriverTokenHash(token), nil
}

// createTaskResp is the create answer of an external-driver task: the task,
// and its driver token, which is never shown again.
type createTaskResp struct {
	TaskDTO
	DriverToken string `json:"driver_token"`
}

// checkExternalDriverCreate validates and normalizes the external-driver
// fields of a create request: turbo is forced off and the target gate on,
// whatever the request says, and a seed intent or a task timeout (whose
// wrap-up runs the planner) are refused. The lane needs the container sandbox.
// For an external task it returns the task's new driver token and its hash.
func (s *Server) checkExternalDriverCreate(req *createTaskReq) (token, hash string, err error) {
	switch req.Driver {
	case "":
		return "", "", nil
	case db.DriverExternal:
	default:
		return "", "", db.ErrTaskDriverInvalid
	}
	if req.SeedFirstIntent != nil && *req.SeedFirstIntent {
		return "", "", errors.New("an external-driver task takes no seed_first_intent: no ARTEX worker runs for it")
	}
	if req.TimeoutSeconds > 0 {
		return "", "", errors.New("an external-driver task takes no timeout_seconds: its wrap-up would run the planner; the caller bounds its own session")
	}
	if s.sandboxMode != sandbox.ModeRequired {
		return "", "", errors.New("an external-driver task needs ARTEX_SANDBOX=required")
	}
	off, on := false, true
	req.Turbo, req.TargetGate = &off, &on
	token, hash, err = newDriverToken()
	if err != nil {
		return "", "", fmt.Errorf("driver token: %w", err)
	}
	return token, hash, nil
}

// driverIntent returns the intent node the lane's calls are recorded under,
// creating it on the first call. Findings, facts and assets the calls write
// anchor to it, as a worker's writes anchor to its intent.
func driverIntent(t *Task) (*db.Node, error) {
	driverIntentMu.Lock()
	defer driverIntentMu.Unlock()
	nodes, err := t.Store.ListAllByKind("intent", 500)
	if err != nil {
		return nil, err
	}
	for _, n := range nodes {
		if n.Origin == driverIntentOrigin {
			return n, nil
		}
	}
	id, err := t.Store.AddNode("intent", map[string]any{
		"summary": "External driver: tool calls an outside agent makes through the driver route, one at a time",
	}, 0, "running", driverIntentOrigin, nil)
	if err != nil {
		return nil, err
	}
	return t.Store.GetNode(id)
}

type driverCallReq struct {
	Tool  string          `json:"tool"`
	Input json.RawMessage `json:"input"`
	// ApprovalID repeats a call that answered "pending" with kind "intercept",
	// after an operator allowed that request: the allow is spent by this run.
	ApprovalID int64 `json:"approval_id,omitempty"`
}

// driverCallResp is the answer of one call. Status is "done" (the tool ran;
// Output and IsError are its result), "blocked" (the guard refused; Message
// says why), "pending" (an approval request is open: PendingID, of kind
// "intercept" or "target"; repeat the call after an operator decided, with
// approval_id for an intercept request; with Output set the tool started and
// stopped at a redirect to a target that needs the approval) or "cancelled" (the task was paused or
// deleted, or the call's time ran out, before or while the tool ran; Output
// holds what the tool returned, if it ran).
type driverCallResp struct {
	Status      string `json:"status"`
	ToolUseID   string `json:"tool_use_id"`
	Output      string `json:"output,omitempty"`
	IsError     bool   `json:"is_error,omitempty"`
	Message     string `json:"message,omitempty"`
	PendingID   int64  `json:"pending_id,omitempty"`
	PendingKind string `json:"pending_kind,omitempty"`
}

// driverRedirectPending is the message of a call whose tool started and was
// redirected to a target that needs an approval.
const driverRedirectPending = "the tool was redirected to a target that is not approved; the redirect was not followed and an approval was requested. Repeat the call after the decision"

// driverCallFailed answers a call that failed inside the panel. The cause goes
// to the server log only, as intercept.DriverCauseAttrs allows: masked by the
// call's masker m, or only its category while the call has no masker yet (m
// nil). The caller gets a fixed message and the call's id, never an internal
// error text.
func driverCallFailed(w http.ResponseWriter, m *redact.Masker, taskID, useID, what string, err error) {
	slog.Warn("[driver] call failed", append([]any{"task", taskID, "call", useID, "step", what}, intercept.DriverCauseAttrs(m, err)...)...)
	writeErr(w, http.StatusInternalServerError, fmt.Sprintf("external driver call failed (%s; reference %s, see the server log)", what, useID))
}

// driverInternalMessages are the guard's and the tools' messages that carry an
// internal error text (a database or model error, a sandbox runner failure):
// the caller gets a fixed text for them instead (driverCallerText).
var driverInternalMessages = []struct{ marker, what string }{
	{intercept.TargetGateUnavailable, intercept.TargetGateUnavailable + ": the target gate could not decide"},
	{"model review failed, applying failure policy", "the review model failed"},
	{"ask judge_failed:", "the review model failed"},
	{"ask invalid_output:", "the review model failed"},
}

// driverSandboxFailed starts the result of a sandboxed Bash call that the
// runner could not run (agent's sandbox Bash tool).
const driverSandboxFailed = "Error: sandbox execution failed"

// driverCallerText is a block message or an error result as the caller of
// call useID gets it: unchanged, unless it carries an internal error text.
// Then the caller gets a fixed text naming the call, and the cause goes to the
// server log only (intercept.DriverInternal, masked by the call's masker
// mask). The records keep the guard's text, masked.
func driverCallerText(mask *redact.Masker, useID, msg string, isErrorResult bool) string {
	if isErrorResult {
		if strings.HasPrefix(msg, driverSandboxFailed) {
			return "Error: " + intercept.DriverInternal(mask, useID, "the sandbox could not run the command", errors.New(msg))
		}
		return msg
	}
	for _, m := range driverInternalMessages {
		if strings.Contains(msg, m.marker) {
			return intercept.DriverInternal(mask, useID, m.what, errors.New(msg))
		}
	}
	return msg
}

// driverMasker is the masker of a call's records: the credential shapes of
// package redact and the values this task must never record: its stored
// passwords, its driver token and the operator token of the request.
func driverMasker(t *Task, taskNum int64, r *http.Request) (*redact.Masker, error) {
	known := []string{r.Header.Get(driverTokenHeader)}
	if auth := r.Header.Get("Authorization"); auth != "" {
		_, tok, _ := strings.Cut(auth, " ")
		known = append(known, tok)
	}
	creds, err := t.Store.TaskCredentials(taskNum)
	if err != nil {
		return nil, err
	}
	for _, c := range creds {
		known = append(known, c.Password)
	}
	return redact.New(known...), nil
}

// taskDriverCall is POST /api/tasks/{id}/driver/call.
//
// Admission, in order: the task is an external-driver task; the request
// carries that task's driver token (X-Artex-Driver-Token) besides the operator
// auth of the route; the container sandbox is required; the task has no other
// driver call in flight (else 409 busy); the call registers as a task
// operation (beginTaskOperation, the barrier task deletion drains), so a
// deletion waits for it or refuses it; and the task is neither ended nor
// paused. The call then runs under the task's exec context, the one Pause and
// deletion cancel, so pausing or deleting the task cancels a call in flight.
func (s *Server) taskDriverCall(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	if t.Driver != db.DriverExternal {
		writeErr(w, http.StatusConflict, "not an external-driver task (create it with \"driver\": \"external\")")
		return
	}
	taskNum, _ := strconv.ParseInt(t.ID, 10, 64)
	if ok, err := s.m.pg.CheckTaskDriverToken(taskNum, r.Header.Get(driverTokenHeader)); err != nil {
		driverCallFailed(w, nil, t.ID, "-", "driver token check", err)
		return
	} else if !ok {
		writeErr(w, http.StatusForbidden, "missing or wrong driver token: "+driverTokenHeader+" must carry the token this task's create answer returned")
		return
	}
	// Fail closed: without the container sandbox Bash would run on the panel host.
	if s.sandboxMode != sandbox.ModeRequired || !agent.SandboxRequired() {
		writeErr(w, http.StatusServiceUnavailable, "the external-driver lane needs ARTEX_SANDBOX=required")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxDriverCallBody)
	var req driverCallReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: the body must be {\"tool\", \"input\", \"approval_id\"} and at most 1 MiB")
		return
	}
	if !slices.Contains(agent.DriverToolNames, req.Tool) {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("tool %q is not offered; the lane runs %v", req.Tool, agent.DriverToolNames))
		return
	}
	if len(req.Input) == 0 || string(req.Input) == "null" {
		req.Input = json.RawMessage(`{}`)
	}
	if !json.Valid(req.Input) {
		writeErr(w, http.StatusBadRequest, "input must be a JSON object")
		return
	}

	// One call per task. The slot is taken before the task operation and freed
	// after it, so everything the call holds is released while it still owns
	// the task.
	if _, busy := driverCallSlots.LoadOrStore(t.ID, struct{}{}); busy {
		writeErr(w, http.StatusConflict, "busy: this task has a driver call in flight; the lane runs one call per task at a time")
		return
	}
	defer driverCallSlots.Delete(t.ID)
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, http.StatusConflict, "task is being deleted")
		return
	}
	defer s.engine.decInflight(t.ID)
	lifecycle := t.lifecycleSnapshot()
	if isTerminalStatus(lifecycle.Status) {
		writeErr(w, http.StatusConflict, "task has ended ("+lifecycle.Status+")")
		return
	}
	// The task's exec context: cancelled by Pause, by deletion and by the
	// server's shutdown, and never handed out live while the task is paused.
	if s.ctx.Err() != nil {
		writeErr(w, http.StatusServiceUnavailable, "the server is shutting down")
		return
	}
	ectx := s.engine.execContextFor(s.ctx, t.ID)
	if lifecycle.Paused || ectx.Err() != nil {
		writeErr(w, http.StatusConflict, "task is paused")
		return
	}
	callCtx, cancelCall := context.WithCancelCause(ectx)
	defer cancelCall(nil)
	stopWatch := context.AfterFunc(r.Context(), func() { cancelCall(errDriverCallerGone) })
	defer stopWatch()
	callCtx, cancelTimeout := context.WithTimeoutCause(callCtx, maxDriverCallDuration, errDriverCallTimedOut)
	defer cancelTimeout()

	useID := newDriverToolUseID()
	// The masker comes first: every later failure is logged through it.
	mask, err := driverMasker(t, taskNum, r)
	if err != nil {
		driverCallFailed(w, nil, t.ID, useID, "record masking", err)
		return
	}
	intent, err := driverIntent(t)
	if err != nil || intent == nil {
		driverCallFailed(w, mask, t.ID, useID, "driver intent", err)
		return
	}
	emit := func(a db.Activity) {
		nid := intent.ID
		a.NodeID, a.Worker = &nid, driverWorkerName
		s.engine.emitActivity(t, a)
	}

	// The context a worker of this task runs with (Engine.runIntent), with two
	// differences: the gate is on and Turbo absent whatever the task's flags say
	// (no Turbo func: no automatic acceptance), and the wait bound is zero, so an
	// unpinned target opens its request and the call returns.
	ctx := intercept.WithTaskContext(callCtx, t.ID, driverWorkerName, emit)
	ctx = intercept.WithTargetScope(ctx, intercept.TargetScope{
		TaskID: t.ID, Enabled: func() bool { return true }, WaitBound: 0,
		Interceptor: t.interceptor, AssessmentIdentity: t.assessmentIdentity,
	})
	ctx = s.engine.withTaskSandbox(ctx, t.ID)
	if sg := s.engine.statefulGuardForTask(); sg != nil {
		ctx = intercept.WithStatefulGuard(ctx, sg)
		ctx = intercept.WithStatefulActor(ctx, t.ID, intent.ID)
		// Released when this call returns; no other call of the task can hold
		// the intent meanwhile (driverCallSlots).
		defer sg.ReleaseIntent(t.ID, intent.ID)
	}
	dc := &intercept.DriverCall{ApprovalID: req.ApprovalID, Mask: mask, CallID: useID}
	ctx = intercept.WithDriverCall(ctx, dc)

	wk := s.agentsForTask(t).wk
	// No finding callback: it queues an event for the planner, which this task
	// does not have.
	res, err := wk.RunDriverTool(ctx, driverWorkerName, taskNum, s.m.assets, t.Store, intent, driverHookRunner(t), emit,
		s.m.enrich, nil, req.Tool, useID, req.Input)
	if errors.Is(err, agent.ErrDriverToolDisabled) {
		writeErr(w, http.StatusConflict, fmt.Sprintf("tool %q is disabled for the work agent in the tool catalog", req.Tool))
		return
	}
	if err != nil {
		driverCallFailed(w, mask, t.ID, useID, "tool run", err)
		return
	}
	if dc.StoreFailure != "" {
		// Refused because the approval store failed, not by a decision. The
		// cause is already in the server log.
		writeErr(w, http.StatusInternalServerError, dc.StoreFailure)
		return
	}
	out := driverCallResp{ToolUseID: useID}
	msg := driverCallerText(mask, useID, res.Message, false)
	output := res.Output
	if res.IsError {
		output = driverCallerText(mask, useID, output, true)
	}
	switch {
	case res.Cancelled:
		out.Status, out.Message, out.Output, out.IsError = "cancelled", msg, output, true
	case res.Blocked && dc.PendingID != 0:
		out.Status, out.Message, out.PendingID, out.PendingKind = "pending", msg, dc.PendingID, dc.PendingKind
	case res.Blocked:
		out.Status, out.Message = "blocked", msg
	case res.IsError && dc.PendingID != 0:
		// The tool ran and stopped at a redirect to a target nothing approved.
		out.Status, out.Message, out.PendingID, out.PendingKind = "pending", driverRedirectPending, dc.PendingID, dc.PendingKind
		out.Output, out.IsError = output, true
	default:
		out.Status, out.Output, out.IsError = "done", output, res.IsError
	}
	writeJSON(w, http.StatusOK, out)
}

func newDriverToolUseID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "driver_" + hex.EncodeToString(b[:])
}
