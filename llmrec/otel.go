package llmrec

import (
	"context"
	"errors"

	"github.com/Autumn-27/artex/telemetry"
	"github.com/Autumn-27/norma/llm"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// WithFormat sets the wire format of the wrapped provider, which names
// gen_ai.provider.name on the recorder's spans. It returns r.
func (r *Recorder) WithFormat(f llm.Format) *Recorder {
	r.format = f
	return r
}

// startSpan opens the GenAI "chat {model}" client span for one LLM call. The
// returned ctx carries the span, so a provider that traces its own work nests
// under it. With no tracer provider installed the span is a no-op.
func (r *Recorder) startSpan(ctx context.Context, session, taskID, worker string) (context.Context, trace.Span) {
	name := telemetry.OperationChat
	if r.model != "" {
		name += " " + r.model
	}
	attrs := []attribute.KeyValue{attribute.String(telemetry.AttrOperationName, telemetry.OperationChat)}
	for _, kv := range [...]struct{ key, value string }{
		{telemetry.AttrProviderName, telemetry.ProviderName(r.format)},
		{telemetry.AttrRequestModel, r.model},
		{telemetry.AttrConversationID, session},
		{telemetry.AttrAgentName, worker},
		{telemetry.AttrTaskID, taskID},
		{telemetry.AttrLLMProfile, r.prof},
	} {
		if kv.value != "" {
			attrs = append(attrs, attribute.String(kv.key, kv.value))
		}
	}
	return telemetry.Tracer().Start(ctx, name,
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(attrs...))
}

// captureContent reports whether span will carry the reply text: only when
// the span is exported and OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT opts in.
func captureContent(span trace.Span) bool {
	return span.IsRecording() && telemetry.ContentModeFromEnv() == telemetry.ContentSpan
}

// endSpan sets the call's outcome on span and ends it. Input and output token
// counts are always set; cache counts only when non-zero. The reply goes on
// the span only in ContentSpan mode. Prompts are never exported: every call
// resends the whole history, so their volume would grow with the square of
// the turns.
func (r *Recorder) endSpan(span trace.Span, usage llm.Usage, stopReason, text, thinking string, err error) {
	if !span.IsRecording() {
		span.End()
		return
	}
	attrs := []attribute.KeyValue{
		attribute.Int(telemetry.AttrUsageInputTokens, usage.InputTokens),
		attribute.Int(telemetry.AttrUsageOutputTokens, usage.OutputTokens),
	}
	if usage.CacheReadTokens > 0 {
		attrs = append(attrs, attribute.Int(telemetry.AttrCacheReadInputTokens, usage.CacheReadTokens))
	}
	if usage.CacheWriteTokens > 0 {
		attrs = append(attrs, attribute.Int(telemetry.AttrCacheWriteInputTokens, usage.CacheWriteTokens))
	}
	if stopReason != "" {
		attrs = append(attrs, attribute.StringSlice(telemetry.AttrResponseFinishReasons, []string{stopReason}))
	}
	if (text != "" || thinking != "") && captureContent(span) {
		attrs = append(attrs, telemetry.OutputMessages(text, thinking, stopReason))
	}
	if err != nil {
		// The status carries the error type, not err.Error(): provider errors
		// include the HTTP response body, which can echo the prompt.
		kind := errorType(err)
		attrs = append(attrs, attribute.String(telemetry.AttrErrorType, kind))
		span.SetStatus(codes.Error, kind)
	}
	span.SetAttributes(attrs...)
	span.End()
}

// errorType maps a call's error to a low-cardinality error.type value.
func errorType(err error) string {
	switch {
	case errors.Is(err, errStreamAbandoned):
		return "stream_abandoned"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "canceled"
	default:
		return "_OTHER"
	}
}
