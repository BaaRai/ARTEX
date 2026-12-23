package agent

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// DriverToolNames are the work-agent tools the external-driver lane runs: the
// sandboxed Bash, the native HTTP tool (WebFetch, paced and gated like the
// agent's), and the finding, fact, scan-ingest and credential tools. Tools that
// only make sense inside ARTEX's own planner loop, skills, MCP and the browser
// are not offered.
var DriverToolNames = []string{
	"Bash", "WebFetch",
	"report_finding", "record_fact", "list_findings", "ingest_scan_output", "list_task_credentials",
}

// ErrDriverToolDisabled reports a tool of the lane that the tool catalog
// disables, or does not bind to the work agent.
var ErrDriverToolDisabled = errors.New("tool disabled for the work agent in the tool catalog")

// ErrDriverToolNotOffered reports a tool name the lane does not run.
var ErrDriverToolNotOffered = errors.New("tool not offered by the external-driver lane")

// DriverResult is the outcome of one external-driver call. Blocked means the
// guard refused the call or opened an approval request for it: the tool did
// not run, and Message is the guard's reason. Cancelled means the call's
// context ended (the task was paused or deleted, the caller went away, or the
// call's time ran out) before or while the tool ran; Message is the cause.
// Otherwise Output is the tool's result, capped like the agent loop caps it,
// and IsError the tool's verdict.
type DriverResult struct {
	Blocked   bool
	Cancelled bool
	Message   string
	Output    string
	IsError   bool
}

// driverTraceUser stands for the user message in the audit of a driver call:
// no model and no prompt are involved.
const driverTraceUser = "external-driver call: the tool and its input were chosen by an outside agent through POST /api/tasks/{id}/driver/call; no model ran"

// rawInputTool is the tool's opt-out of the schema check, as the norma harness
// reads it.
type rawInputTool interface{ AcceptsRawInput() bool }

// RunDriverTool runs ONE tool of the work agent's set for intent the way the
// agent loop runs a model's tool call (norma harness execOne): the PreToolUse
// hooks first, which may block the call or rewrite its input, then the schema
// check, the tool's own permission check, the call in the run context of a
// worker of this task (sandbox, target scope and stateful guard come from ctx,
// as runIntent builds it), the output cap, and the PostToolUse hooks. No model
// is involved: the caller chose the tool and its input.
//
// The call is recorded as captureRun records a worker's call: a tool_use and a
// tool_result activity row through emit (toolUseActivity, toolResultActivity),
// and an audit trace (intercept.WithTrace) that correlates the guard's
// approval rows with this call exactly and writes the call's result to the
// approval row it ran under. An approval the guard matched is spent only on
// the final input, after every rewrite (intercept.DriverCall.Commit).
//
// What the records keep differs from a worker's call in one way: the input and
// the result in the activity rows, the trace and the approval row are masked
// and capped (the DriverCall's masker, package redact); the caller still gets
// the result as the tool returned it. A Go error of the tool (a failure inside
// the panel, not the tool's own error result) is replaced by a fixed text
// naming the call; its cause goes to the server log only.
func (w *Worker) RunDriverTool(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string), toolName, toolUseID string, input json.RawMessage) (DriverResult, error) {
	if !slices.Contains(DriverToolNames, toolName) {
		return DriverResult{}, ErrDriverToolNotOffered
	}
	if intent == nil || hooks == nil {
		return DriverResult{}, errors.New("external driver: intent and hooks are required")
	}
	ctx, _, base, _ := w.workerTools(ctx, name, taskID, as, ts, intent, enr, notifyFinding)
	// The tool catalog has the final say on the built-in tools, as for a worker
	// (AugmentTools): a disabled tool is dropped, and descriptions, schemas and
	// defaults are the operator's. Skills and MCP are not loaded.
	if resolve := ToolResolve(); resolve != nil {
		base = resolve(ctx, "worker", base)
	}
	tools := withWebFetch(ctx, base, w.proxyAddr, w.proxyCACert)
	i := slices.IndexFunc(tools, func(t actool.CoreTool) bool { return t.Name() == toolName })
	if i < 0 {
		return DriverResult{}, ErrDriverToolDisabled
	}
	t := tools[i]
	runDir := ensureRunDir(w.workDir, taskID, intent.ID)
	ctx = intercept.WithReviewContext(ctx, runDir, intercept.ReviewBackground{})

	mask, _ := intercept.RecordMasker(ctx)
	ctx, trace := intercept.WithTrace(ctx, driverTraceUser, nil)
	defer trace.Finish()
	rec := func(a db.Activity) {
		if a.Kind == "tool_result" {
			trace.Append(db.InterceptContextEntry{Kind: a.Kind, Tool: a.Tool, ToolUseID: a.ToolUseID, Text: a.Detail, IsError: a.IsError})
		}
		if emit != nil {
			emit(a)
		}
	}
	// The trace takes the raw input: its digest binds the approval rows. The
	// trace's own copy of the input stays in memory (one call per trace).
	trace.Start(toolUseID, toolName, input)
	rec(toolUseActivity(toolName, toolUseID, string(mask.JSON(input))))
	// finish records the result as the agent loop hands it to a model: a
	// blocked call reads "Blocked by hook: <reason>".
	finish := func(r DriverResult) (DriverResult, error) {
		out, isErr := r.Output, r.IsError || r.Blocked || r.Cancelled
		switch {
		case r.Blocked:
			out = "Blocked by hook: " + r.Message
		case r.Cancelled && out == "":
			out = "Cancelled: " + r.Message
		}
		shown := mask.Output(out)
		trace.Complete(toolUseID, shown, isErr)
		rec(toolResultActivity(toolName, toolUseID, shown, isErr))
		return r, nil
	}
	cancelled := func() (DriverResult, bool) {
		if ctx.Err() == nil {
			return DriverResult{}, false
		}
		return DriverResult{Cancelled: true, Message: context.Cause(ctx).Error()}, true
	}

	dc := intercept.DriverCallFromContext(ctx)
	if block, msg, updated := hooks.PreToolUse(ctx, toolName, input); block {
		if dc != nil && dc.StoreFailure != "" {
			msg = dc.StoreFailure // not a rejection: the approval store failed
		}
		return finish(DriverResult{Blocked: true, Message: msg})
	} else if len(updated) > 0 {
		input = updated
	}
	validate := func(in json.RawMessage) error {
		if r, ok := t.(rawInputTool); ok && r.AcceptsRawInput() {
			return nil
		}
		return actool.ValidateInput(t.InputSchema(), in)
	}
	if err := validate(input); err != nil {
		return finish(DriverResult{Output: "Error: invalid tool input: " + err.Error(), IsError: true})
	}
	pc := permission.Context{Mode: permission.ModeBypass, WorkingDir: runDir}
	dec := permission.Evaluate(ctx, permission.Request{
		ToolName: toolName, Input: input, IsReadOnly: t.IsReadOnly(input),
		ToolDecision: t.CheckPermissions(ctx, input, pc), Ctx: pc,
	})
	if dec.Behavior != permission.Allow {
		return finish(DriverResult{Output: "Tool call was not permitted: " + dec.Message, IsError: true})
	}
	if len(dec.UpdatedInput) > 0 {
		if err := validate(dec.UpdatedInput); err != nil {
			return finish(DriverResult{Output: "Error: invalid tool input: " + err.Error(), IsError: true})
		}
		if re := t.CheckPermissions(ctx, dec.UpdatedInput, pc); re.Behavior == permission.Deny {
			return finish(DriverResult{Output: "Tool call was not permitted: " + re.Message, IsError: true})
		}
		input = dec.UpdatedInput
	}
	if r, ok := cancelled(); ok {
		return finish(r)
	}
	// input is final: an approval the guard matched must cover exactly it.
	msg := dc.Commit(ctx, toolName, toolUseID, input)
	if r, ok := cancelled(); ok {
		// Cancelled while the approval was spent: the tool does not start.
		dc.NotStarted()
		return finish(r)
	}
	if msg != "" {
		return finish(DriverResult{Blocked: true, Message: msg})
	}
	tc := &actool.ToolContext{
		WorkingDir: runDir,
		AgentID:    name,
		ToolUseID:  toolUseID,
		OutputDir:  TaskToolOutputDir(w.workDir, taskID, runDir),
		Env:        append(proxyEnv(w.proxyAddr, w.proxyCACert), taskEnv(taskID)),
	}
	res, err := t.Call(ctx, input, tc)
	if err != nil {
		res = actool.Errorf("Error: " + intercept.DriverInternal(mask, toolUseID, "the tool failed", err))
	}
	out := actool.CaptureOnce(tc, res.Flatten())
	raw, _ := json.Marshal(out)
	hooks.PostToolUse(ctx, toolName, input, raw, res.IsError)
	r := DriverResult{Output: out, IsError: res.IsError}
	if c, ok := cancelled(); ok {
		r.Cancelled, r.Message = true, c.Message
	}
	return finish(r)
}
