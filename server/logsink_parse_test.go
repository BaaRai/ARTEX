package server

import "testing"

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

// The decision line intercept writes through the default slog handler
// (intercept.TestDecisionLogDefaultHandlerLine pins it byte for byte) is filed
// under tag intercept at the level of the line.
func TestLogsinkParseInterceptDecisionLine(t *testing.T) {
	const fields = "pending_id=7 task_id=6 agent=work#2 tool=Bash status=denied decided_by=rule rule_id=22 tool_use_id=toolu_01 run_id=r1 input_digest=abc"
	cases := []struct{ line, level, text string }{
		{"2026/12/20 10:00:00 WARN [intercept] decision " + fields, "warn", "decision " + fields},
		{"2026/12/20 10:00:00 INFO [intercept] decision " + fields, "info", "decision " + fields},
		{"2026/12/20 10:00:00 ERROR [intercept] decision not recorded " + fields + ` err="sql: database is closed"`, "error",
			"decision not recorded " + fields + ` err="sql: database is closed"`},
	}
	for _, c := range cases {
		got := parseLog(c.line)
		if got.Level != c.level || got.Tag != "intercept" || got.Text != c.text {
			t.Errorf("%q: level/tag/text = %q/%q/%q, want %q/intercept/%q", c.line, got.Level, got.Tag, got.Text, c.level, c.text)
		}
	}
}
