package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/llmrec"
)

type recordCaptureHandler struct {
	mu      sync.Mutex
	records []slog.Record
}

func (h *recordCaptureHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *recordCaptureHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	h.records = append(h.records, r.Clone())
	h.mu.Unlock()
	return nil
}

func (h *recordCaptureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *recordCaptureHandler) WithGroup(string) slog.Handler      { return h }

func (h *recordCaptureHandler) snapshot() []slog.Record {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]slog.Record, len(h.records))
	copy(out, h.records)
	return out
}

type jsonLogCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *jsonLogCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.Write(p)
}

func (c *jsonLogCapture) snapshot() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.buf.Bytes())
}

func (c *jsonLogCapture) records(t *testing.T) []map[string]any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(c.snapshot()))
	var records []map[string]any
	for {
		var record map[string]any
		if err := decoder.Decode(&record); err == io.EOF {
			return records
		} else if err != nil {
			t.Fatalf("decode captured log: %v", err)
		}
		records = append(records, record)
	}
}

func captureTestLogs(t *testing.T) *jsonLogCapture {
	t.Helper()
	capture := &jsonLogCapture{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(capture, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return capture
}

func TestSlogCaptureIncludesLoggerContext(t *testing.T) {
	capture := captureTestLogs(t)
	slog.Default().With("request", "REQUEST_CANARY").WithGroup("scope").
		With("host", "private.example.test").Warn("context canary", "path", "/private-path")

	records := capture.records(t)
	if len(records) != 1 {
		t.Fatalf("got %d records, want 1", len(records))
	}
	delete(records[0], "time")
	want := map[string]any{
		"level": "WARN", "msg": "context canary", "request": "REQUEST_CANARY",
		"scope": map[string]any{"host": "private.example.test", "path": "/private-path"},
	}
	if !reflect.DeepEqual(records[0], want) {
		t.Error("capture lost or misplaced the logger's context attributes")
	}
}

func TestSlogPreservesTagsAndLevels(t *testing.T) {
	handler := &recordCaptureHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(handler))
	t.Cleanup(func() { slog.SetDefault(prev) })

	noaWarn("sess-1")("fallback triggered")
	_, capt := llmrec.NewCapture(context.Background())
	logTestConnection(Config{Format: FormatBedrockGateway}, capt)

	var sawNoa, sawLLMTest bool
	for _, r := range handler.snapshot() {
		if r.Level == slog.LevelWarn && strings.HasPrefix(r.Message, "[noa]") {
			r.Attrs(func(a slog.Attr) bool {
				if a.Key == "session" && a.Value.String() == "sess-1" {
					sawNoa = true
					return false
				}
				return true
			})
		}
		if r.Level == slog.LevelWarn && strings.HasPrefix(r.Message, "[llm-test]") {
			sawLLMTest = true
		}
	}
	if !sawNoa {
		t.Fatalf("expected WARN [noa] record with session=sess-1; got %d records", len(handler.snapshot()))
	}
	if !sawLLMTest {
		t.Fatalf("expected WARN [llm-test] record; got %d records", len(handler.snapshot()))
	}
}

func TestIntentShadowWarningsOmitPrivateDataFromLogsAndResults(t *testing.T) {
	store := guardTaskStore(t)
	factID := addGuardNode(t, store, "fact", map[string]any{
		"subtype": "gate_constant", "host": "private.example.test", "path": "/private-path",
	}, "confirmed")
	closedID := addGuardNode(t, store, "fact", map[string]any{
		"subtype": "capability", "status": "closed", "verb": "VERB_CANARY",
		"object": "OBJECT_CANARY", "close_reason": "REASON_CANARY",
	}, "confirmed")
	tools := NewToolSet(store, "planner")
	SetCapabilityStrictMode(false)
	t.Cleanup(ResetCapabilityStrictMode)
	SetGateConstantStrictMode(false)
	t.Cleanup(ResetGateConstantStrictMode)

	capture := captureTestLogs(t)

	res := callGuardTool(t, tools.addIntent(), `{"summary":"SUMMARY_CANARY https://private.example.test/private-path"}`)
	if res.IsError || strings.Contains(res.Flatten(), "SUMMARY_CANARY") {
		t.Fatal("expected success without echoing the private summary")
	}

	batch := callGuardTool(t, tools.addIntent(), `{"intents":[{"summary":"Inspect an independent fixture.","consumes":[`+itoa(closedID)+`],"gains":[{"verb":"read","object":"fixture"}]}]}`)
	if batch.IsError {
		t.Fatalf("batch add_intent failed: %s", batch.Flatten())
	}
	var result struct {
		IDs      []int64           `json:"ids"`
		Warnings map[string]string `json:"warnings"`
	}
	if err := json.Unmarshal([]byte(batch.Flatten()), &result); err != nil {
		t.Fatalf("decode batch result: %v", err)
	}
	if len(result.IDs) != 1 || result.IDs[0] <= 0 {
		t.Fatalf("expected one created intent, got %v", result.IDs)
	}
	if want := "intent consumes closed capability #" + itoa(closedID); len(result.Warnings) != 1 || result.Warnings["0"] != want {
		t.Error("expected the indexed closed-capability warning to contain only the fact reference")
	}
	want := map[string]map[string]any{
		"[capability] shadow flag on add_intent": {
			"level": "WARN", "msg": "[capability] shadow flag on add_intent", "reason": "missing_gains",
		},
		"[gate-constant] shadow flag on add_intent": {
			"level": "WARN", "msg": "[gate-constant] shadow flag on add_intent", "fact_id": float64(factID),
		},
	}
	for _, r := range capture.records(t) {
		msg, _ := r["msg"].(string)
		if expected, ok := want[msg]; ok {
			delete(r, "time")
			if !reflect.DeepEqual(r, expected) {
				t.Errorf("WARN %q contains unexpected fields or values", msg)
			}
			delete(want, msg)
		}
	}
	for _, private := range []string{"SUMMARY_CANARY", "private.example.test", "/private-path", "VERB_CANARY", "OBJECT_CANARY", "REASON_CANARY"} {
		if bytes.Contains(capture.snapshot(), []byte(private)) {
			t.Errorf("intent log contains %q", private)
		}
		if strings.Contains(res.Flatten(), private) || strings.Contains(batch.Flatten(), private) {
			t.Errorf("intent response contains %q", private)
		}
	}
	for msg := range want {
		t.Errorf("missing WARN %q", msg)
	}
}
