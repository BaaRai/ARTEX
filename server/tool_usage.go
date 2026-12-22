package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/telemetry"
)

type toolUsageRecorder interface {
	InsertToolUsage(*db.ToolUsage) error
}

// meteredTool records one ledger row after a tool is invoked, with its outcome
// and latency. It embeds the resolved tool so schema overrides, defaults and
// permission behavior remain unchanged.
type meteredTool struct {
	actool.CoreTool
	recorder toolUsageRecorder
	toolKey  string
	agentKey string
	ri       agent.RunInfo
}

func meterTool(t actool.CoreTool, recorder toolUsageRecorder, toolKey, agentKey string, ri agent.RunInfo) actool.CoreTool {
	if recorder == nil {
		return t
	}
	return &meteredTool{CoreTool: t, recorder: recorder, toolKey: toolKey, agentKey: agentKey, ri: ri}
}

// AcceptsRawInput forwards the resolved tool's opt-out of the harness schema
// check; the embedded interface alone would hide it from the harness's type
// assertion.
func (m *meteredTool) AcceptsRawInput() bool {
	r, ok := m.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

func (m *meteredTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (res actool.Result, err error) {
	ctx, span := startToolSpan(ctx, m)
	start := time.Now()
	panicked := true
	defer func() {
		isErr := panicked || err != nil || res.IsError
		errClass := toolErrorClass(ctx, err, res)
		if panicked {
			errClass = "panic"
		}
		endToolSpan(span, start, errClass)
		if ierr := m.recorder.InsertToolUsage(&db.ToolUsage{
			ToolKey:       m.toolKey,
			AgentKey:      m.agentKey,
			TaskID:        m.ri.TaskID,
			ExplorationID: m.ri.ExplorationID,
			IntentID:      m.ri.IntentID,
			SessionID:     m.ri.SessionID,
			IsError:       isErr,
			DurationMs:    int(time.Since(start).Milliseconds()),
			ErrorClass:    errClass,
		}); ierr != nil {
			log.Printf("[toolusage] insert %s: %v", m.toolKey, ierr)
		}
	}()
	res, err = m.CoreTool.Call(ctx, input, tc)
	panicked = false
	return res, err
}

// toolErrorClass labels a failed call for the ledger and the span: cancelled,
// timeout, permission, or a generic tool error. Empty on success.
func toolErrorClass(ctx context.Context, err error, res actool.Result) string {
	if err == nil && !res.IsError {
		return ""
	}
	text := strings.ToLower(fmt.Sprint(err))
	if res.IsError {
		text += " " + strings.ToLower(res.Flatten())
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded), ctx.Err() == context.DeadlineExceeded,
		strings.Contains(text, "deadline exceeded"), strings.Contains(text, "timed out"),
		strings.Contains(text, "handshake timeout"), strings.Contains(text, "i/o timeout"):
		return "timeout"
	case errors.Is(err, context.Canceled), ctx.Err() == context.Canceled, strings.Contains(text, "context canceled"):
		return "cancelled"
	case strings.Contains(text, "permission denied"), strings.Contains(text, "not permitted"), strings.Contains(text, "unauthorized"):
		return "permission"
	default:
		return "tool_error"
	}
}

// startToolSpan opens the execute_tool span for one metered call. It nests
// under whatever span the run context carries (the provider's chat span when
// instrumented); telemetry off returns a nil span, ended for free.
func startToolSpan(ctx context.Context, m *meteredTool) (context.Context, trace.Span) {
	if !telemetry.Enabled() {
		return ctx, nil
	}
	attrs := []attribute.KeyValue{
		attribute.String(telemetry.AttrOperationName, telemetry.OperationExecuteTool),
		attribute.String(telemetry.AttrToolName, m.toolKey),
	}
	if m.agentKey != "" {
		attrs = append(attrs, attribute.String(telemetry.AttrAgentName, m.agentKey))
	}
	if m.ri.TaskID > 0 {
		attrs = append(attrs, attribute.String(telemetry.AttrTaskID, strconv.FormatInt(m.ri.TaskID, 10)))
	}
	return telemetry.Tracer().Start(ctx, telemetry.OperationExecuteTool+" "+m.toolKey,
		trace.WithSpanKind(trace.SpanKindInternal), trace.WithAttributes(attrs...))
}

// endToolSpan records the call's duration and outcome, then ends it. class is
// the same error class written to the usage ledger (empty on success).
func endToolSpan(span trace.Span, started time.Time, class string) {
	if span == nil {
		return
	}
	span.SetAttributes(attribute.Int64("artex.tool.duration_ms", time.Since(started).Milliseconds()))
	if class != "" {
		span.SetAttributes(attribute.String(telemetry.AttrErrorType, class))
		span.SetStatus(codes.Error, class)
	}
	span.End()
}
