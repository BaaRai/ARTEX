// Package telemetry exports ARTEX's LLM and tool calls as OpenTelemetry traces,
// following the OTel GenAI semantic conventions. It is opt-in: nothing is
// created, started or sent unless an OTLP endpoint is configured through the
// standard OTEL_EXPORTER_OTLP_ENDPOINT or OTEL_EXPORTER_OTLP_TRACES_ENDPOINT
// variable, and OTEL_SDK_DISABLED=true always turns it off.
package telemetry

import (
	"context"
	"os"
	"strconv"
	"strings"
	"sync/atomic"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

// instrumentationName is the tracer name every ARTEX span is created under.
const instrumentationName = "github.com/Autumn-27/artex"

// defaultAttributeValueLengthLimit caps attribute values when the operator has
// not set OTEL_ATTRIBUTE_VALUE_LENGTH_LIMIT, so a captured tool output or model
// reply cannot produce an arbitrarily large span.
const defaultAttributeValueLengthLimit = 16384

var enabled atomic.Bool

// Init configures trace export from the standard OTEL_* environment variables.
// When no OTLP endpoint is set, or OTEL_SDK_DISABLED is true, it leaves the
// global no-op provider in place and returns a no-op shutdown. The returned
// shutdown flushes buffered spans; bound it with a context deadline.
func Init(ctx context.Context, serviceVersion string) (shutdown func(context.Context) error, err error) {
	noopShutdown := func(context.Context) error { return nil }
	if !configured() {
		enabled.Store(false)
		return noopShutdown, nil
	}

	exporter, err := otlptracehttp.New(ctx)
	if err != nil {
		return noopShutdown, err
	}
	// Defaults first, then the environment, so OTEL_SERVICE_NAME and
	// OTEL_RESOURCE_ATTRIBUTES override them.
	res, err := resource.New(ctx,
		resource.WithAttributes(
			attribute.String("service.name", "artex"),
			attribute.String("service.version", serviceVersion),
		),
		resource.WithFromEnv(),
	)
	if err != nil {
		return noopShutdown, err
	}
	limits := sdktrace.NewSpanLimits()
	if os.Getenv("OTEL_ATTRIBUTE_VALUE_LENGTH_LIMIT") == "" && os.Getenv("OTEL_SPAN_ATTRIBUTE_VALUE_LENGTH_LIMIT") == "" {
		limits.AttributeValueLengthLimit = defaultAttributeValueLengthLimit
	}
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter),
		sdktrace.WithResource(res),
		sdktrace.WithRawSpanLimits(limits),
	)
	otel.SetTracerProvider(tp)
	enabled.Store(true)
	return tp.Shutdown, nil
}

// configured reports whether the environment asks for trace export.
func configured() bool {
	if disabled, err := strconv.ParseBool(strings.TrimSpace(os.Getenv("OTEL_SDK_DISABLED"))); err == nil && disabled {
		return false
	}
	return strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")) != "" ||
		strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")) != ""
}

// Enabled reports whether Init configured trace export.
func Enabled() bool { return enabled.Load() }

// Tracer returns the tracer ARTEX spans are created with. It follows the
// global provider, so it is a no-op until Init enables export.
func Tracer() trace.Tracer { return otel.Tracer(instrumentationName) }

// ContentMode says which signals may carry message and tool content.
type ContentMode int

const (
	// ContentNone exports no prompts, replies or tool arguments/results.
	ContentNone ContentMode = iota
	// ContentSpan adds content attributes to spans.
	ContentSpan
)

// ContentModeFromEnv reads OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT, the
// opt-in the GenAI semantic conventions define. ARTEX emits no GenAI events, so
// SPAN_AND_EVENT behaves as SPAN_ONLY and EVENT_ONLY as NO_CONTENT; an unknown
// value is NO_CONTENT. It reads the variable on every call.
func ContentModeFromEnv() ContentMode {
	switch strings.ToUpper(strings.TrimSpace(os.Getenv("OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT"))) {
	case "SPAN_ONLY", "SPAN_AND_EVENT":
		return ContentSpan
	default:
		return ContentNone
	}
}
