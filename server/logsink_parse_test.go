package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"testing"
)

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

// actorLogGoal has "failed" in it, a word the keyword guess reads as an error.
const actorLogGoal = "verify the failed login path at http://127.0.0.1:9/login and record whether the lockout notice is shown"

// sinkLineWith returns the one sink line whose text starts with prefix.
func sinkLineWith(t *testing.T, sink *logSinkT, prefix string) LogLine {
	t.Helper()
	lines, _ := sink.recent(0, 0)
	var found []LogLine
	for _, l := range lines {
		if strings.HasPrefix(l.Text, prefix) {
			found = append(found, l)
		}
	}
	if len(found) != 1 {
		t.Fatalf("want one sink line starting %q, got %d:\n%s", prefix, len(found), sinkText(sink))
	}
	return found[0]
}

// (d) The created-task line of POST /api/tasks goes through slog, so its level
// word sets the sink level: a goal that mentions "failed" stays info.
func TestLogsinkParseCreatedTaskKeepsInfoLevel(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	sink, _ := captureLogSink(t)
	const desc = "actor log level test"
	t.Cleanup(func() {
		_, _ = s.m.PG().Exec(`DELETE FROM tasks WHERE description = $1`, desc)
		_, _ = s.m.PG().Exec(`DELETE FROM explorations WHERE description = $1`, desc)
		_, _ = s.m.PG().Exec(`DELETE FROM assets WHERE type = 'ip' AND ip = '127.0.0.1'`)
	})
	resp := request("POST", "/api/tasks", fmt.Sprintf(`{"description":%q,"goal":%q}`, desc, actorLogGoal))
	if resp.Code != http.StatusCreated {
		t.Fatalf("create status %d body=%s", resp.Code, resp.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &created); err != nil || created.ID == "" {
		t.Fatalf("create response: %v %s", err, resp.Body.String())
	}
	got := sinkLineWith(t, sink, "created task ")
	artex := artexUser(t, s)
	want := fmt.Sprintf(`created task task_id=%s description="actor log level test" goal=%q actor=user actor_user_id=%d actor_username=ARTEX actor_session="" actor_method=legacy_token actor_ip=192.0.2.1`,
		created.ID, actorLogGoal, artex.ID)
	if got.Level != "info" || got.Tag != "task" || got.Text != want {
		t.Fatalf("created-task line = %+v, want level info, tag task, text:\n%s", got, want)
	}
}

// Positive twin: the same goal in the old log.Printf form is still guessed an
// error, so the level fix lives in the call site and not in parseLog.
func TestLogsinkParseOldCreatedTaskLineGuessesError(t *testing.T) {
	var buf bytes.Buffer
	log.New(&buf, "", log.LstdFlags).Printf("[task] created task #%s description=%q goal=%q", "42", "actor log level test", actorLogGoal)
	got := parseLog(strings.TrimSuffix(buf.String(), "\n"))
	want := fmt.Sprintf(`[task] created task #42 description="actor log level test" goal=%q`, actorLogGoal)
	if got.Level != "error" || got.Tag != "task" || got.Text != want {
		t.Fatalf("old-style line = %+v, want level error, tag task, text %q", got, want)
	}
}
