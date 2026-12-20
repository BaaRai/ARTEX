package intercept

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// syncBuffer is a bytes.Buffer safe for the concurrent writes of the
// goroutines a test starts (HandleAsk) and the reads of the test.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// captureSlog sends the default slog logger to a text handler without the
// time attribute and restores the previous logger, and the standard logger
// slog.SetDefault redirects, when the test ends.
func captureSlog(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	prev, prevOut, prevFlags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		},
	})))
	t.Cleanup(func() {
		slog.SetDefault(prev)
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	})
	return buf
}

// decisionLines returns the lines of out that log a decision, recorded or not.
func decisionLines(out string) []string {
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, `msg="[intercept] decision`) {
			lines = append(lines, l)
		}
	}
	return lines
}

// sha256Hex is the digest the audit stores for an input that is already
// canonical JSON (one key, no HTML characters), computed here independently.
func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// withCall stores the correlated call the agent hook would have stored.
func withCall(ctx context.Context, a db.InterceptAudit) context.Context {
	return context.WithValue(ctx, callKey{}, a)
}

// (a) The line of a rule's denial names the row, who asked, the outcome and the
// audit correlation, at WARN.
func TestDecisionLogRuleDenialLine(t *testing.T) {
	buf := captureSlog(t)
	rule := int64(22)
	audit := &db.InterceptAudit{ToolUseID: "toolu_01", RunID: "r1", InputDigest: "abc"}
	logDecision(true, decisionLogAttrs(7, "6", "work#2", "Bash", "denied", "rule", &rule, audit))

	want := `level=WARN msg="[intercept] decision" pending_id=7 task_id=6 agent=work#2 tool=Bash status=denied decided_by=rule rule_id=22 tool_use_id=toolu_01 run_id=r1 input_digest=abc` + "\n"
	if got := buf.String(); got != want {
		t.Fatalf("log =\n%q\nwant\n%q", got, want)
	}
}

// An allow is INFO, and a decision without a rule or an audit keeps every key
// with an empty value.
func TestDecisionLogAllowWithoutRuleLine(t *testing.T) {
	buf := captureSlog(t)
	logDecision(false, decisionLogAttrs(8, "", "", "WebFetch", "allowed", "model", nil, nil))

	want := `level=INFO msg="[intercept] decision" pending_id=8 task_id="" agent="" tool=WebFetch status=allowed decided_by=model rule_id="" tool_use_id="" run_id="" input_digest=""` + "\n"
	if got := buf.String(); got != want {
		t.Fatalf("log =\n%q\nwant\n%q", got, want)
	}
}

// Without slog.SetDefault the line goes through the standard logger, which the
// server's log sink captures: the level word, then the [intercept] tag.
func TestDecisionLogDefaultHandlerLine(t *testing.T) {
	var buf syncBuffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) })

	rule := int64(22)
	audit := &db.InterceptAudit{ToolUseID: "toolu_01", RunID: "r1", InputDigest: "abc"}
	logDecision(true, decisionLogAttrs(7, "6", "work#2", "Bash", "denied", "rule", &rule, audit))

	want := "WARN [intercept] decision pending_id=7 task_id=6 agent=work#2 tool=Bash status=denied decided_by=rule rule_id=22 tool_use_id=toolu_01 run_id=r1 input_digest=abc\n"
	if got := buf.String(); got != want {
		t.Fatalf("log =\n%q\nwant\n%q", got, want)
	}
}

// (b) The tool input and the rule message never reach the log line; the
// digest of the input does.
func TestDecisionLogOmitsInputAndMessage(t *testing.T) {
	buf := captureSlog(t)
	input := `{"command":"echo sk-SECRET123"}`
	ctx := WithTaskContext(context.Background(), "6", "work#2", nil)
	New(closedStore(t)).Log(ctx, 0, Decision{Action: "deny", RuleID: 22, Message: "blocked sk-MSGSECRET"}, "Bash", []byte(input), "denied")

	out := buf.String()
	for _, secret := range []string{"sk-SECRET123", "sk-MSGSECRET", "echo"} {
		if strings.Contains(out, secret) {
			t.Errorf("log carries %q:\n%s", secret, out)
		}
	}
	// Positive twin: the same line identifies the input by its digest.
	if want := " input_digest=" + sha256Hex(input) + " "; !strings.Contains(out, want) {
		t.Fatalf("log lacks %q:\n%s", want, out)
	}
	if n := len(decisionLines(out)); n != 1 {
		t.Fatalf("%d decision lines, want 1:\n%s", n, out)
	}
}

// (d) A decision the store fails to record is logged at ERROR with the row's
// correlation and the error, once; Log returns and logs no recorded decision.
func TestDecisionLogStoreErrorIsLogged(t *testing.T) {
	buf := captureSlog(t)
	input := `{"command":"id"}`
	ctx := withCall(WithTaskContext(context.Background(), "6", "work#2", nil),
		db.InterceptAudit{ToolUseID: "toolu_01", RunID: "r1", Correlation: "exact", InputDigest: sha256Hex(input)})
	New(closedStore(t)).Log(ctx, 0, Decision{Action: "deny", RuleID: 22, Message: "no"}, "Bash", []byte(input), "denied")

	want := `level=ERROR msg="[intercept] decision not recorded" pending_id=0 task_id=6 agent=work#2 tool=Bash status=denied decided_by=rule rule_id=22 tool_use_id=toolu_01 run_id=r1 input_digest=` +
		sha256Hex(input) + ` err="sql: database is closed"` + "\n"
	if got := buf.String(); got != want {
		t.Fatalf("log =\n%q\nwant\n%q", got, want)
	}
}

// (c) Against PostgreSQL, every kind of decision yields exactly one line, and
// the line names the row the store wrote: rule, model, human, turbo, timeout.
func TestDecisionLogDecidedByEveryKind(t *testing.T) {
	d := targetTestDB(t)
	ic := New(d)
	r, err := d.CreateInterceptRule("decision log", "tool_input", "regex", "sk-SECRET123", "deny", "", 1, false, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteInterceptRule(r.ID) })
	const taskID = "decision-log-test"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, taskID) })
	input := `{"command":"echo sk-SECRET123"}`
	digest := sha256Hex(input)
	call := db.InterceptAudit{ToolUseID: "toolu_01", RunID: "r1", Correlation: "exact", InputDigest: digest}
	ctx := withCall(WithTaskContext(context.Background(), taskID, "work#2", nil), call)

	// lastID is the newest row of the test task.
	lastID := func() int64 {
		t.Helper()
		var id int64
		if err := d.QueryRow(`SELECT max(id) FROM intercept_pending WHERE task_id=$1`, taskID).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	line := func(level string, id int64, status, by, rule, extra string) string {
		return fmt.Sprintf(`level=%s msg="[intercept] decision" pending_id=%d task_id=%s agent=work#2 tool=Bash status=%s decided_by=%s rule_id=%s tool_use_id=toolu_01 run_id=r1 input_digest=%s%s`,
			level, id, taskID, status, by, rule, digest, extra)
	}
	check := func(name string, buf *syncBuffer, want string) {
		t.Helper()
		out := buf.String()
		lines := decisionLines(out)
		if len(lines) != 1 || lines[0] != want {
			t.Errorf("%s: decision lines = %q\nwant [%q]", name, lines, want)
		}
		if strings.Contains(out, "sk-SECRET123") {
			t.Errorf("%s: log carries the input:\n%s", name, out)
		}
	}

	t.Run("rule", func(t *testing.T) {
		buf := captureSlog(t)
		ic.Log(ctx, 0, Decision{Action: "deny", RuleID: r.ID, Message: "no"}, "Bash", []byte(input), "denied")
		id := lastID()
		row, err := d.GetInterceptDetail(id)
		if err != nil || row == nil || row.DecidedBy != "rule" || row.Status != "denied" {
			t.Fatalf("row %d = %+v, %v; want denied by rule", id, row, err)
		}
		check("rule", buf, line("WARN", id, "denied", "rule", fmt.Sprint(r.ID), ""))
	})
	t.Run("model", func(t *testing.T) {
		buf := captureSlog(t)
		ic.Log(ctx, 0, Decision{Action: "allow", Message: "[model] fine"}, "Bash", []byte(input), "allowed")
		id := lastID()
		row, err := d.GetInterceptDetail(id)
		if err != nil || row == nil || row.DecidedBy != "model" || row.Status != "allowed" {
			t.Fatalf("row %d = %+v, %v; want allowed by model", id, row, err)
		}
		check("model", buf, line("INFO", id, "allowed", "model", `""`, ""))
	})
	t.Run("human", func(t *testing.T) {
		buf := captureSlog(t)
		audit := auditFor(ctx, Decision{Action: "ask"}, []byte(input), "pending")
		id, err := d.CreateInterceptPending(0, 0, taskID, "work#2", "Bash", []byte(input), "ask", audit)
		if err != nil {
			t.Fatal(err)
		}
		if err := ic.Decide(id, true, "ARTEX", "192.0.2.5"); err != nil {
			t.Fatal(err)
		}
		check("human", buf, line("INFO", id, "allowed", "human", `""`, " approver=ARTEX approver_addr=192.0.2.5"))
		// A second click decides nothing and logs nothing.
		if err := ic.Decide(id, false, "ARTEX", "192.0.2.5"); err != ErrAlreadyDecided {
			t.Fatalf("second Decide = %v, want ErrAlreadyDecided", err)
		}
		check("human twice", buf, line("INFO", id, "allowed", "human", `""`, " approver=ARTEX approver_addr=192.0.2.5"))
	})
	t.Run("human deny", func(t *testing.T) {
		buf := captureSlog(t)
		audit := auditFor(ctx, Decision{Action: "ask"}, []byte(input), "pending")
		id, err := d.CreateInterceptPending(0, 0, taskID, "work#2", "Bash", []byte(input), "ask", audit)
		if err != nil {
			t.Fatal(err)
		}
		if err := ic.Decide(id, false, "ARTEX", "192.0.2.5"); err != nil {
			t.Fatal(err)
		}
		check("human deny", buf, line("WARN", id, "denied", "human", `""`, " approver=ARTEX approver_addr=192.0.2.5"))
	})
	t.Run("timeout", func(t *testing.T) {
		buf := captureSlog(t)
		allowed := ic.HandleAsk(ctx, 0, Decision{Action: "ask", Message: "ask", TimeoutEnabled: true, TimeoutSeconds: 1, TimeoutAction: "deny"}, "Bash", []byte(input))
		if allowed {
			t.Fatal("HandleAsk timed out to allow, want deny")
		}
		id := lastID()
		row, err := d.GetInterceptDetail(id)
		if err != nil || row == nil || row.Status != "timeout" {
			t.Fatalf("row %d = %+v, %v; want timeout", id, row, err)
		}
		check("timeout", buf, line("WARN", id, "timeout", "timeout", `""`, ""))
	})
}

// Turbo's acceptance of a classic ask is logged as decided by turbo, with no
// approver.
func TestDecisionLogDecidedByTurbo(t *testing.T) {
	d := targetTestDB(t)
	ic := New(d)
	scope, _, _ := turboScope(t, d, ic, time.Minute, true)
	input := `{"command":"echo sk-SECRET123"}`
	digest := sha256Hex(input)
	ctx := WithTargetScope(withCall(WithTaskContext(context.Background(), scope.TaskID, "work#2", nil),
		db.InterceptAudit{ToolUseID: "toolu_01", RunID: "r1", Correlation: "exact", InputDigest: digest}), scope)

	buf := captureSlog(t)
	if !ic.HandleAsk(ctx, 0, Decision{Action: "ask", Message: "classic ask"}, "Bash", []byte(input)) {
		t.Fatal("Turbo did not accept the ask")
	}
	var id int64
	if err := d.QueryRow(`SELECT id FROM intercept_pending WHERE task_id=$1`, scope.TaskID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf(`level=INFO msg="[intercept] decision" pending_id=%d task_id=%s agent=work#2 tool=Bash status=allowed decided_by=turbo rule_id="" tool_use_id=toolu_01 run_id=r1 input_digest=%s approver="" approver_addr=""`,
		id, scope.TaskID, digest)
	out := buf.String()
	if lines := decisionLines(out); len(lines) != 1 || lines[0] != want {
		t.Fatalf("decision lines = %q\nwant [%q]", lines, want)
	}
	if strings.Contains(out, "sk-SECRET123") {
		t.Fatalf("log carries the input:\n%s", out)
	}
}
