package telemetry

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace/noop"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/proto"
)

// clearOTelEnv unsets every variable Init reads, so a test starts from "not
// configured" whatever the developer's shell exports, and restores the global
// provider afterwards so tests do not leak an SDK provider into each other.
func clearOTelEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
		"OTEL_SDK_DISABLED", "OTEL_SERVICE_NAME", "OTEL_RESOURCE_ATTRIBUTES",
		"OTEL_ATTRIBUTE_VALUE_LENGTH_LIMIT", "OTEL_SPAN_ATTRIBUTE_VALUE_LENGTH_LIMIT",
		"OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT",
	} {
		t.Setenv(k, "")
	}
	t.Cleanup(func() {
		otel.SetTracerProvider(noop.NewTracerProvider())
		enabled.Store(false)
	})
}

// otlpSink is an OTLP/HTTP trace endpoint that keeps every request it receives.
type otlpSink struct {
	mu       sync.Mutex
	paths    []string
	ctypes   []string
	requests []*coltracepb.ExportTraceServiceRequest
}

func newOTLPSink(t *testing.T) (*otlpSink, *httptest.Server) {
	t.Helper()
	s := &otlpSink{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req := &coltracepb.ExportTraceServiceRequest{}
		if err := proto.Unmarshal(body, req); err != nil {
			t.Errorf("decode OTLP body: %v", err)
		}
		s.mu.Lock()
		s.paths = append(s.paths, r.Method+" "+r.URL.Path)
		s.ctypes = append(s.ctypes, r.Header.Get("Content-Type"))
		s.requests = append(s.requests, req)
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return s, srv
}

func TestInitDisabledWithoutEndpoint(t *testing.T) {
	clearOTelEnv(t)
	shutdown, err := Init(context.Background(), "v1.2.3")
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if Enabled() {
		t.Fatal("Enabled() = true with no OTLP endpoint configured")
	}
	_, span := Tracer().Start(context.Background(), "probe")
	if span.IsRecording() {
		t.Fatal("span is recording while telemetry is disabled")
	}
	span.End()
	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
}

func TestSDKDisabledWins(t *testing.T) {
	clearOTelEnv(t)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4318")
	t.Setenv("OTEL_SDK_DISABLED", "true")
	shutdown, err := Init(context.Background(), "v1.2.3")
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	defer shutdown(context.Background())
	if Enabled() {
		t.Fatal("Enabled() = true although OTEL_SDK_DISABLED=true")
	}
}

func TestInitEnabledExportsToEndpoint(t *testing.T) {
	clearOTelEnv(t)
	sink, srv := newOTLPSink(t)
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", srv.URL+"/v1/traces")
	shutdown, err := Init(context.Background(), "v1.2.3")
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if !Enabled() {
		t.Fatal("Enabled() = false with OTEL_EXPORTER_OTLP_TRACES_ENDPOINT set")
	}
	_, span := Tracer().Start(context.Background(), "probe")
	span.End()
	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}

	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.requests) == 0 {
		t.Fatal("endpoint received no export")
	}
	if sink.paths[0] != "POST /v1/traces" {
		t.Fatalf("request = %q, want POST /v1/traces", sink.paths[0])
	}
	if sink.ctypes[0] != "application/x-protobuf" {
		t.Fatalf("Content-Type = %q, want application/x-protobuf", sink.ctypes[0])
	}
	res := map[string]string{}
	for _, kv := range sink.requests[0].GetResourceSpans()[0].GetResource().GetAttributes() {
		res[kv.GetKey()] = kv.GetValue().GetStringValue()
	}
	if res["service.name"] != "artex" {
		t.Fatalf("service.name = %q, want artex", res["service.name"])
	}
	if res["service.version"] != "v1.2.3" {
		t.Fatalf("service.version = %q, want v1.2.3", res["service.version"])
	}
}

func TestInitUnreachableEndpointDoesNotBlock(t *testing.T) {
	clearOTelEnv(t)
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://127.0.0.1:1/v1/traces")
	shutdown, err := Init(context.Background(), "v1.2.3")
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	start := time.Now()
	for i := 0; i < 100; i++ {
		_, span := Tracer().Start(context.Background(), "probe")
		span.End()
	}
	if d := time.Since(start); d > 50*time.Millisecond {
		t.Fatalf("ending 100 spans took %v with the collector down, want < 50ms", d)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start = time.Now()
	_ = shutdown(ctx) // an export error is expected; only the time bound matters
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("shutdown took %v with a 2s context, want < 3s", d)
	}
}

func TestContentModeFromEnv(t *testing.T) {
	cases := map[string]ContentMode{
		"":               ContentNone,
		"no_content":     ContentNone,
		"span_only":      ContentSpan,
		"SPAN_AND_EVENT": ContentSpan,
		"EVENT_ONLY":     ContentNone,
		"garbage":        ContentNone,
	}
	for in, want := range cases {
		t.Setenv("OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT", in)
		if got := ContentModeFromEnv(); got != want {
			t.Errorf("ContentModeFromEnv() with %q = %v, want %v", in, got, want)
		}
	}
}

func TestContentAttributeTruncatedByDefaultLimit(t *testing.T) {
	clearOTelEnv(t)
	sink, srv := newOTLPSink(t)
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", srv.URL+"/v1/traces")
	shutdown, err := Init(context.Background(), "v1.2.3")
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	_, span := Tracer().Start(context.Background(), "probe")
	span.SetAttributes(attribute.String("big", strings.Repeat("x", 20000)))
	span.End()
	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}

	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.requests) == 0 {
		t.Fatal("endpoint received no export")
	}
	spans := sink.requests[0].GetResourceSpans()[0].GetScopeSpans()[0].GetSpans()
	for _, kv := range spans[0].GetAttributes() {
		if kv.GetKey() == "big" {
			if n := len(kv.GetValue().GetStringValue()); n != 16384 {
				t.Fatalf("exported attribute length = %d, want 16384", n)
			}
			return
		}
	}
	t.Fatal("attribute \"big\" missing from the exported span")
}

func TestProviderName(t *testing.T) {
	cases := map[llm.Format]string{
		"anthropic":        "anthropic",
		"openai":           "openai",
		"openai-responses": "openai",
		"bedrock-gateway":  "aws.bedrock",
		"ollama":           "ollama",
	}
	for in, want := range cases {
		if got := ProviderName(in); got != want {
			t.Errorf("ProviderName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOutputMessagesJSON(t *testing.T) {
	var msgs []struct {
		Role  string `json:"role"`
		Parts []struct {
			Type    string `json:"type"`
			Content string `json:"content"`
		} `json:"parts"`
		FinishReason string `json:"finish_reason"`
	}
	if err := json.Unmarshal([]byte(OutputMessagesJSON("hi", "", "end_turn")), &msgs); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	if len(msgs) != 1 || msgs[0].Role != "assistant" {
		t.Fatalf("messages = %+v, want one assistant message", msgs)
	}
	if len(msgs[0].Parts) != 1 || msgs[0].Parts[0].Type != "text" || msgs[0].Parts[0].Content != "hi" {
		t.Fatalf("parts = %+v, want only a text part \"hi\" (empty reasoning left out)", msgs[0].Parts)
	}
	if msgs[0].FinishReason != "end_turn" {
		t.Fatalf("finish_reason = %q, want end_turn", msgs[0].FinishReason)
	}

	if err := json.Unmarshal([]byte(OutputMessagesJSON("hi", "thought", "end_turn")), &msgs); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	if len(msgs[0].Parts) != 2 || msgs[0].Parts[1].Type != "reasoning" || msgs[0].Parts[1].Content != "thought" {
		t.Fatalf("parts = %+v, want a reasoning part after the text", msgs[0].Parts)
	}
}
