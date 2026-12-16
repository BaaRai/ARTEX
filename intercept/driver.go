package intercept

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/redact"
	"github.com/jackc/pgx/v5/pgconn"
)

// DriverCall is the state of one call of the external-driver lane (POST
// /api/tasks/{id}/driver/call) as it passes the task's guard. The lane never
// holds a request open for a decision: an ask opens its approval request and
// returns at once, and the caller comes back with the same call after an
// operator decided.
//
// ApprovalID is set by the caller: an intercept approval request it opened
// earlier for the same call. PendingID and PendingKind are set by the gate: the
// request this call opened or still waits on, "intercept" for an ask of a rule
// or "target" for an unpinned target.
//
// An allowed ApprovalID is not spent by the guard: the guard only records that
// it matched the input the guard saw (approved). The run spends it in Commit,
// once the input that will actually run is final (after every PreToolUse
// rewrite, the schema check and the permission rewrite), and only if that
// input is the one the operator approved.
//
// Mask masks what the lane writes to records (see recordInput): the task's
// stored passwords and the credential shapes of package redact. Nil masks the
// shapes only.
type DriverCall struct {
	ApprovalID  int64
	PendingID   int64
	PendingKind string
	Mask        *redact.Masker

	approved *driverApproval
}

// driverApproval is an operator's allow the guard matched for this call.
type driverApproval struct {
	i            *Interceptor
	id           int64
	taskID, tool string
	digest       string
	toolUseID    string // set by Commit: the run that spent it
}

// Driver call pending kinds.
const (
	DriverPendingIntercept = "intercept"
	DriverPendingTarget    = "target"
)

// DriverInternalError is what the lane's caller is told of a failure inside the
// panel: the cause goes to the server log only, under the call's id.
const DriverInternalError = "internal error in the panel; the cause is in the server log"

// DriverInternal logs the cause of an internal failure of the external-driver
// call useID and returns the fixed text its caller gets instead. m is the
// call's masker (DriverCall.Mask), nil when the call has none yet; the log
// keeps what DriverCauseAttrs allows of err.
func DriverInternal(m *redact.Masker, useID, what string, err error) string {
	slog.Warn("[driver] internal error", append([]any{"call", useID, "step", what}, DriverCauseAttrs(m, err)...)...)
	return fmt.Sprintf("%s: %s (call %s)", what, DriverInternalError, useID)
}

// DriverCauseAttrs are the log attributes of err, the cause of an internal
// failure of a lane call: always its category (DriverErrorCategory), and its
// text only as the call's masker m masks it (redact.Masker.Log: the task's
// stored passwords, the call's tokens and the credential shapes). Without a
// masker, or with a text m cannot vouch for (a short stored password in it),
// the log keeps the category alone: a secret the generic shapes do not know
// never reaches the server log.
func DriverCauseAttrs(m *redact.Masker, err error) []any {
	attrs := []any{"category", DriverErrorCategory(err)}
	if err == nil {
		return attrs
	}
	if cause, ok := m.Log(err.Error()); ok {
		attrs = append(attrs, "cause", cause)
	}
	return attrs
}

// DriverErrorCategory names the kind of err without any of its text: the
// context's end, no row, a Postgres error by its SQLSTATE code, a network
// error, a JSON error, or else the Go type of the innermost error.
func DriverErrorCategory(err error) string {
	var pgErr *pgconn.PgError
	var netErr net.Error
	var syntaxErr *json.SyntaxError
	var typeErr *json.UnmarshalTypeError
	switch {
	case err == nil:
		return "none"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline_exceeded"
	case errors.Is(err, sql.ErrNoRows):
		return "no_rows"
	case errors.As(err, &pgErr):
		return "postgres_" + sqlState(pgErr.Code)
	case errors.As(err, &netErr) && netErr.Timeout():
		return "network_timeout"
	case errors.As(err, &netErr):
		return "network"
	case errors.As(err, &syntaxErr), errors.As(err, &typeErr):
		return "json"
	}
	for u := errors.Unwrap(err); u != nil; u = errors.Unwrap(err) {
		err = u
	}
	return fmt.Sprintf("go_error_%T", err)
}

// sqlState keeps a SQLSTATE code (five characters of [0-9A-Z]) and nothing
// else that could stand in its place.
func sqlState(code string) string {
	if len(code) != 5 {
		return "unknown"
	}
	for _, r := range code {
		if (r < '0' || r > '9') && (r < 'A' || r > 'Z') {
			return "unknown"
		}
	}
	return code
}

// DriverApprovalRewritten is the block message of a call whose approved input
// was rewritten after the approval: the approval is invalidated.
const DriverApprovalRewritten = "the input that would run is not the input the operator approved (rewritten after the approval); the approval is invalidated, repeat the call without approval_id to open a new request"

type driverCallKey struct{}

// WithDriverCall marks ctx as one call of the external-driver lane.
func WithDriverCall(ctx context.Context, dc *DriverCall) context.Context {
	return context.WithValue(ctx, driverCallKey{}, dc)
}

// DriverCallFromContext returns the lane state of ctx, nil outside the lane.
func DriverCallFromContext(ctx context.Context) *DriverCall {
	dc, _ := ctx.Value(driverCallKey{}).(*DriverCall)
	return dc
}

// Commit binds the approval this call's guard matched, if any, to the
// effective input: the input that is about to run, after every rewrite. It
// returns "" when the call may run: no approval was involved, or the approval
// covers exactly this input and is now spent by this run (toolUseID; the run's
// result is written to the approval row when the call's audit trace completes
// it). Otherwise it returns the reason the call must not run; a rewritten input
// invalidates the approval for good.
func (dc *DriverCall) Commit(ctx context.Context, toolName, toolUseID string, effective []byte) string {
	if dc == nil || dc.approved == nil {
		return ""
	}
	a := dc.approved
	if a.toolUseID != "" {
		return "the approval was already spent by this call"
	}
	if toolName != a.tool || digestInput(effective) != a.digest {
		if err := a.i.db.InvalidateDriverApproval(a.id, a.taskID, "input rewritten after the approval"); err != nil {
			return DriverInternal(dc.Mask, toolUseID, "the approval could not be invalidated", err)
		}
		return DriverApprovalRewritten
	}
	ok, err := a.i.db.ConsumeDriverApproval(a.id, a.taskID, a.tool, a.digest, toolUseID)
	if err != nil {
		return DriverInternal(dc.Mask, toolUseID, "the approval could not be spent", err)
	}
	if !ok {
		return "the approval is not valid for this call (already used, or not allowed)"
	}
	a.toolUseID = toolUseID
	if t, _ := ctx.Value(traceKey{}).(*Trace); t != nil {
		id := a.id
		t.bind(toolUseID, func(status, output string, cut bool) {
			_ = a.i.db.CompleteDriverApproval(id, toolUseID, status, output, cut)
		})
	}
	return ""
}

// handleDriverAsk is HandleAsk for the external-driver lane. It never waits
// and never accepts on its own (Turbo does not apply to the lane):
//
//   - with an ApprovalID the caller holds, the call may go on only if that
//     request is this task's, names the same tool and input digest, an
//     operator allowed it, and it is not spent. It is not spent here: Commit
//     spends it on the final input. A request still open is reported pending
//     again, any other outcome blocks.
//   - without one, the pending request is created (the approvals page and the
//     task stream show it as for any worker) and the call is reported pending.
func (i *Interceptor) handleDriverAsk(ctx context.Context, dc *DriverCall, convID int64, dec Decision, toolName string, input []byte) bool {
	taskID, agentName := taskInfoFromCtx(ctx)
	digest := digestInput(input)
	if dc.ApprovalID > 0 {
		row, err := i.db.GetInterceptDetail(dc.ApprovalID)
		if err != nil || row == nil || row.TaskID == nil || *row.TaskID != taskID || row.ToolName != toolName ||
			row.Audit == nil || row.Audit.InputDigest != digest {
			return false
		}
		switch row.Status {
		case "pending":
			dc.PendingID, dc.PendingKind = row.ID, DriverPendingIntercept
			return false
		case "allowed":
			// Whether it is spent is Commit's to check, atomically.
			if dc.approved != nil && dc.approved.id != row.ID {
				return false
			}
			dc.approved = &driverApproval{i: i, id: row.ID, taskID: taskID, tool: toolName, digest: digest}
			return true
		}
		return false
	}
	audit := auditFor(ctx, dec, input, "pending")
	if audit.InputDigest == "" {
		audit.InputDigest = digest
	}
	shown := recordInput(ctx, input)
	pendingID, err := i.db.CreateInterceptPending(dec.RuleID, convID, taskID, agentName, toolName, shown, recordText(ctx, dec.Message), recordAudit(ctx, audit))
	if err != nil {
		return false
	}
	dc.PendingID, dc.PendingKind = pendingID, DriverPendingIntercept
	if emit := taskEmitFromCtx(ctx); emit != nil && convID == 0 {
		detail, _ := json.Marshal(map[string]any{"pending_id": pendingID, "tool": toolName, "input": json.RawMessage(shown)})
		emit(db.Activity{
			Kind:    "intercept_request",
			Summary: fmt.Sprintf("tool %s requests approval (#%d)", toolName, pendingID),
			Detail:  string(detail),
		})
	}
	return false
}

// What the lane records. A call of the external-driver lane writes its tool
// input and output to records an operator reads later: the approval and
// decision rows (intercept_pending), the target requests and the target
// gate's decision rows, the audit of those rows, and the task's activity. In
// the lane these records keep a masked and capped copy (package redact); the
// input digest that binds an approval is still taken from the raw input, so
// masking never changes what an approval covers. Outside the lane (ARTEX's
// own worker, chat) records are written as before.

// RecordMasker returns the masker of the lane call in ctx, and false outside
// the lane.
func RecordMasker(ctx context.Context) (*redact.Masker, bool) {
	dc := DriverCallFromContext(ctx)
	if dc == nil {
		return nil, false
	}
	return dc.Mask, true
}

// recordInput is the tool input a record keeps.
func recordInput(ctx context.Context, input []byte) []byte {
	m, lane := RecordMasker(ctx)
	if !lane || len(input) == 0 {
		return input
	}
	return m.JSON(input)
}

// recordText is a reason or an output text a record keeps.
func recordText(ctx context.Context, s string) string {
	m, lane := RecordMasker(ctx)
	if !lane {
		return s
	}
	return m.Output(s)
}

// recordAudit is the audit a record keeps: in the lane a copy with every text
// that can quote the input or the output masked (the context entries, the
// judge's input and evidence, the reasons and the result). The digests are
// kept: they are the raw input's, and bind the approval.
func recordAudit(ctx context.Context, a *db.InterceptAudit) *db.InterceptAudit {
	m, lane := RecordMasker(ctx)
	if !lane || a == nil {
		return a
	}
	c := *a
	c.UserMessage = m.Text(a.UserMessage)
	if a.Context != nil {
		c.Context = make([]db.InterceptContextEntry, len(a.Context))
		for n, e := range a.Context {
			e.Text = m.Output(e.Text)
			c.Context[n] = e
		}
	}
	if len(a.ModelInput) > 0 {
		c.ModelInput = m.JSON(a.ModelInput)
	}
	if a.JudgeAnswers != nil {
		c.JudgeAnswers = make([]db.JudgeAnswer, len(a.JudgeAnswers))
		for n, j := range a.JudgeAnswers {
			j.Evidence = m.Text(j.Evidence)
			c.JudgeAnswers[n] = j
		}
	}
	c.InitialReason = m.Text(a.InitialReason)
	c.DecisionReason = m.Text(a.DecisionReason)
	c.Output = m.Output(a.Output)
	return &c
}
