package llmrec

import (
	"bytes"
	"context"
	"log"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/artex/db"
)

func TestUsageHookPanicIsContained(t *testing.T) {
	var buf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(orig)
	usageHookPanicLog.Store(0)
	var calls atomic.Int32
	usageHookSuppressed.Store(0)
	SetUsageHook(func(db.LLMUsage) { calls.Add(1); panic("SECRET boom") })
	defer SetUsageHook(nil)

	r := &Recorder{model: "m", prof: "p"}
	for i := 0; i < 3; i++ {
		r.recordUsage(context.Background(), llm.CompletionRequest{}, "", "7", 0, "worker", llm.Usage{InputTokens: 5}, 1, "ok", "completed")
	}
	if calls.Load() != 3 {
		t.Fatalf("hook calls = %d, want 3 (a panic must not stop later calls)", calls.Load())
	}
	if n := strings.Count(buf.String(), "[budget] hook panic"); n != 1 {
		t.Fatalf("panic log lines = %d, want 1 (rate limited)\n%s", n, buf.String())
	}
	out := buf.String()
	if strings.Contains(out, "SECRET") {
		t.Fatalf("the panic value must not be logged:\n%s", out)
	}
	if !strings.Contains(out, "hook panic (string)") || !strings.Contains(out, "goroutine ") || !strings.Contains(out, "TestUsageHookPanicIsContained") {
		t.Fatalf("want the panic type and a stack trace:\n%s", out)
	}
	// The next line, after the window, says how many were left out.
	buf.Reset()
	usageHookPanicLog.Store(0)
	r.recordUsage(context.Background(), llm.CompletionRequest{}, "", "7", 0, "worker", llm.Usage{InputTokens: 5}, 1, "ok", "completed")
	if !strings.Contains(buf.String(), "2 similar panics suppressed") {
		t.Fatalf("want the suppressed count in the next line:\n%s", buf.String())
	}
}

func TestUsageHookIgnoresRowsWithoutTaskAndPassesTheRow(t *testing.T) {
	var got []db.LLMUsage
	SetUsageHook(func(u db.LLMUsage) { got = append(got, u) })
	defer SetUsageHook(nil)

	r := &Recorder{model: "m", prof: "p"}
	r.recordUsage(context.Background(), llm.CompletionRequest{}, "", "", 0, "chat", llm.Usage{}, 1, "ok", "completed")
	r.recordUsage(context.Background(), llm.CompletionRequest{}, "", "9", 0, "worker", llm.Usage{InputTokens: 11, OutputTokens: 3}, 1, "ok", "completed")
	if len(got) != 1 {
		t.Fatalf("hook rows = %d, want 1 (the row without a task id is ignored)", len(got))
	}
	if got[0].TaskID != "9" || got[0].InputTokens != 11 || got[0].OutputTokens != 3 || got[0].ProfileName != "p" {
		t.Fatalf("hook row = %+v", got[0])
	}
}

func BenchmarkUsageHook(b *testing.B) {
	var n atomic.Int64
	SetUsageHook(func(u db.LLMUsage) { n.Add(int64(u.InputTokens)) })
	defer SetUsageHook(nil)
	u := db.LLMUsage{TaskID: "42", InputTokens: 1}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		callUsageHook(u)
	}
}
