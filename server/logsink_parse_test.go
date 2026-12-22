package server

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Restoring a DB log row reconstructs the [tag] prefix so correlation IDs match live lines.
func TestLogLineFromDBRestoresTaskIDFromTag(t *testing.T) {
	got := logLineFromDB(&db.DBLog{
		ID:        1,
		CreatedAt: time.Unix(1700000000, 0).UTC(),
		Level:     "info",
		Tag:       "task 7",
		Text:      "done",
	})
	if got.TaskID != "7" {
		t.Fatalf("TaskID = %q, want 7", got.TaskID)
	}
}

func TestLogSinkRecentWithGapSingleSnapshot(t *testing.T) {
	sink := &logSinkT{cap: 3}
	for i := 0; i < 5; i++ {
		sink.add(LogLine{Level: "info", Tag: "t", Text: "line"})
	}
	last := sink.seq // ring holds [last-2, last-1, last]
	lines, cursor, _, hasGap := sink.recentWithGap(last-3, 0, 10, logFilter{})
	if hasGap {
		t.Fatalf("since=first-1 should not report a gap")
	}
	if len(lines) != 3 || lines[0].Seq != last-2 || cursor != last {
		t.Fatalf("lines=%v cursor=%d, want 3 lines from %d cursor=%d", lines, cursor, last-2, last)
	}
	lines, cursor, gap, hasGap := sink.recentWithGap(last-4, 0, 10, logFilter{})
	if !hasGap || gap.Seq != last-3 || len(lines) != 3 || cursor != last {
		t.Fatalf("gap=%v hasGap=%v lines=%d cursor=%d", gap, hasGap, len(lines), cursor)
	}
}

// The line as the default slog handler writes it through the standard logger.
func TestParseLogSlogWarnLineKeepsTagAndLevel(t *testing.T) {
	line := "2026/11/23 13:48:50 WARN [traffic] MITM failed, falling back to passthrough host=example.com ttl=1m0s err=boom"
	got := parseLog(line)
	if got.Tag != "traffic" {
		t.Fatalf("tag = %q, want traffic", got.Tag)
	}
	if got.Level != "warn" {
		t.Fatalf("level = %q, want warn", got.Level)
	}
	want := "MITM failed, falling back to passthrough host=example.com ttl=1m0s err=boom"
	if got.Text != want {
		t.Fatalf("text = %q, want %q", got.Text, want)
	}
}

func TestParseLogSlogLevelWords(t *testing.T) {
	cases := map[string]string{
		"2026/11/23 13:48:50 INFO [egress] noise profile active profile=balanced": "info",
		"2026/11/23 13:48:50 DEBUG [enrich] probe":                                "info",
		"2026/11/23 13:48:50 ERROR [evidence] cleanup failed err=disk":            "error",
	}
	for line, level := range cases {
		if got := parseLog(line); got.Level != level {
			t.Fatalf("%q: level = %q, want %q", line, got.Level, level)
		}
	}
}

// Lines without a level word keep the keyword guess and the leading-tag rule.
func TestParseLogWithoutLevelWordKeepsRules(t *testing.T) {
	got := parseLog("2026/11/23 13:48:50 [pg] connection refused")
	if got.Tag != "pg" || got.Level != "error" {
		t.Fatalf("tag/level = %q/%q, want pg/error", got.Tag, got.Level)
	}
	if got.Text != "[pg] connection refused" {
		t.Fatalf("text = %q, want the line with its tag", got.Text)
	}
}

// A real slog level (level=INFO in the text-handler form) beats the keyword
// classifier, and the correlation ids the line carries are exposed.
func TestParseLogSlogLevelAndCorrelation(t *testing.T) {
	line := `time=2026-12-18T10:00:00Z level=WARN msg="worker connection refused, retrying" task_id=7 trace_id=4BF92F3577B34DA6A3CE929D0E0E4736 session=s-abc-1`
	got := parseLog(line)
	if got.Level != "warn" {
		t.Fatalf("level = %q, want warn (the real level, not the refused/error keyword)", got.Level)
	}
	if got.TaskID != "7" || got.SessionID != "s-abc-1" || got.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("correlation ids = task %q session %q trace %q", got.TaskID, got.SessionID, got.TraceID)
	}
}

// The LstdFlags form carries ids too, and a real level word still wins over the
// keyword guess.
func TestParseLogLevelWordBeatsKeywordWithTaskID(t *testing.T) {
	got := parseLog("2026/12/18 10:00:00 INFO [mcp] connection refused but recovered task 42")
	if got.Level != "info" || got.TaskID != "42" {
		t.Fatalf("level/task = %q/%q, want info/42", got.Level, got.TaskID)
	}
	if got := parseLog("[planner] task 9 stalled"); got.TaskID != "9" {
		t.Fatalf("task id = %q, want 9", got.TaskID)
	}
	if got := parseLog("[planner] tasks/12/i3 finished"); got.TaskID != "12" {
		t.Fatalf("task id = %q, want 12", got.TaskID)
	}
}
