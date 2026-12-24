package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/redact"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/harness"
	"github.com/jackc/pgx/v5/pgconn"
)

// driverRecords returns everything the panel recorded for task id: its
// activity rows and its approval, decision and target rows with their audit.
func (f *driverFixture) driverRecords(t *testing.T, id string) string {
	t.Helper()
	task, _ := f.m.Task(id)
	var activity, rows string
	if err := f.m.pg.QueryRow(`SELECT COALESCE(string_agg(COALESCE(summary,'') || ' ' || COALESCE(detail,''), E'\n'), '')
		FROM activity WHERE exploration_id=$1`, task.ExpID).Scan(&activity); err != nil {
		t.Fatal(err)
	}
	if err := f.m.pg.QueryRow(`SELECT COALESCE(string_agg(tool_input::text || ' ' || COALESCE(reason,'') || ' ' || COALESCE(audit::text,''), E'\n'), '')
		FROM intercept_pending WHERE task_id=$1`, id).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	var ring strings.Builder
	for _, e := range task.Guard.Audit() {
		ring.WriteString(e.Command + " " + e.Reason + "\n")
	}
	return activity + "\n" + rows + "\n" + ring.String()
}

// A secret in a driver call's input or in its tool's output never lands in a
// record: the activity rows (tool_use, tool_result, intercept_request), the
// allowed, denied and asked approval rows with their audit and the run's
// result, the target request and the target gate's decision row, and the
// guard's audit ring. The values are masked where they stand; the rest of the
// record stays readable. The caller still gets the tool's output as it ran.
func TestExternalDriverRecordsMaskSecrets(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	n, _ := strconv.ParseInt(id, 10, 64)
	task, _ := f.m.Task(id)

	stored := sentinel("storedpw")
	if _, err := task.Store.UpsertTaskCredential(n, db.TaskCredentialInput{Domain: "app.example", Username: "alice", Password: stored, Source: "user"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.pg.Assets().CreateTaskInterceptRule(n, "block", "exact_domain", "blocked-driver.example", "fixture", true); err != nil {
		t.Fatal(err)
	}
	s := map[string]string{}
	for _, k := range []string{"bearer", "dbpw", "opt", "out", "ask", "deny", "url", "block"} {
		s[k] = sentinel(k)
	}
	f.runner.mu.Lock()
	f.runner.execResp = sandbox.ExecResponse{Stdout: "driver-ok\naccess_token=" + s["out"] + "\npassword for alice: " + stored + "\n"}
	f.runner.mu.Unlock()

	// Allowed by a rule (a decided row, completed with the run's result).
	allow := sentinel("allow")
	f.interceptRule(t, "allow", allow)
	code, body := f.call(t, id, "Bash", fmt.Sprintf(`{"command":"echo %s; echo 'Authorization: Bearer %s'; DB_PASSWORD=%s mysql --password %s; echo %s"}`,
		allow, s["bearer"], s["dbpw"], s["opt"], stored), 0)
	if code != 200 || body["status"] != "done" {
		t.Fatalf("allowed call: %d %v", code, body)
	}
	// The caller gets the output as the tool returned it.
	if out := fmt.Sprint(body["output"]); !strings.Contains(out, s["out"]) || !strings.Contains(out, stored) {
		t.Fatalf("caller output was masked: %q", out)
	}

	// Asked, approved, run (the approval row gets the run's result).
	ask := sentinel("askrule")
	f.interceptRule(t, "ask", ask)
	askInput := fmt.Sprintf(`{"command":"echo %s -u admin:%s"}`, ask, s["ask"])
	_, body = f.call(t, id, "Bash", askInput, 0)
	pid := pendingOf(t, body, intercept.DriverPendingIntercept)
	if code, body := f.do(t, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", pid), `{"decision":"allowed"}`); code != 200 {
		t.Fatalf("decide: %d %v", code, body)
	}
	if code, body := f.call(t, id, "Bash", askInput, pid); code != 200 || body["status"] != "done" {
		t.Fatalf("approved call: %d %v", code, body)
	}

	// Denied by a rule.
	deny := sentinel("denyrule")
	f.interceptRule(t, "deny", deny)
	if _, body := f.call(t, id, "Bash", fmt.Sprintf(`{"command":"echo %s; echo 'X-Api-Key: %s'"}`, deny, s["deny"]), 0); body["status"] != "blocked" {
		t.Fatalf("deny: %v", body)
	}
	// A target request (credentials in the URL), and a target block.
	if _, body := f.call(t, id, "WebFetch", fmt.Sprintf(`{"url":"https://u:%s@out-of-scope.example/","prompt":"x"}`, s["url"]), 0); body["status"] != "pending" {
		t.Fatalf("target request: %v", body)
	}
	if _, body := f.call(t, id, "Bash", fmt.Sprintf(`{"command":"curl -s -H 'Authorization: Bearer %s' https://blocked-driver.example/"}`, s["block"]), 0); body["status"] != "blocked" {
		t.Fatalf("target block: %v", body)
	}

	rec := f.driverRecords(t, id)
	for k, v := range s {
		if strings.Contains(rec, v) {
			t.Errorf("secret %s (%s) recorded", k, v)
		}
	}
	if strings.Contains(rec, stored) {
		t.Error("the stored password was recorded")
	}
	// Masked where it stood; the rest is kept.
	for _, keep := range []string{redact.Mark, allow, ask, deny, "out-of-scope.example", "blocked-driver.example", "driver-ok", "mysql --password"} {
		if !strings.Contains(rec, keep) {
			t.Errorf("records lost %q", keep)
		}
	}
	var kinds int
	if err := f.m.pg.QueryRow(`SELECT count(DISTINCT kind) FROM activity WHERE exploration_id=$1 AND kind IN ('tool_use','tool_result','intercept_request')`, task.ExpID).Scan(&kinds); err != nil || kinds != 3 {
		t.Fatalf("activity kinds: %d %v", kinds, err)
	}
	var withOutput int
	if err := f.m.pg.QueryRow(`SELECT count(*) FROM intercept_pending WHERE task_id=$1 AND audit->>'output' LIKE '%driver-ok%'`, id).Scan(&withOutput); err != nil || withOutput < 2 {
		t.Fatalf("approval rows with the run's result: %d %v", withOutput, err)
	}
}

// The upstream worker path records as before: outside the lane the record
// helpers leave input and text alone.
func TestExternalDriverRecordMaskingLaneOnly(t *testing.T) {
	ctx := t.Context()
	if _, lane := intercept.RecordMasker(ctx); lane {
		t.Fatal("a plain context is in the lane")
	}
	if _, lane := intercept.RecordMasker(intercept.WithDriverCall(ctx, &intercept.DriverCall{})); !lane {
		t.Fatal("a driver call is not in the lane")
	}
}

// failUpdates makes every UPDATE of approval row pid fail in the database, with
// an error text that must not reach the caller.
func (f *driverFixture) failUpdates(t *testing.T, pid int64, text string) {
	t.Helper()
	name := fmt.Sprintf("artex_driver_test_fail_%d", pid)
	if _, err := f.m.pg.Exec(fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'injected failure %s'; END $$`, name, text)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.pg.Exec(fmt.Sprintf(`CREATE TRIGGER %s BEFORE UPDATE ON intercept_pending FOR EACH ROW
		WHEN (OLD.id = %d) EXECUTE FUNCTION %s()`, name, pid, name)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.m.pg.Exec(fmt.Sprintf(`DROP TRIGGER IF EXISTS %s ON intercept_pending`, name))
		_, _ = f.m.pg.Exec(fmt.Sprintf(`DROP FUNCTION IF EXISTS %s()`, name))
	})
}

// A database error while the approval is spent or invalidated answers the
// caller a fixed text with the call's id; the error text stays out of the
// answer and out of the records, and the tool does not run.
func TestExternalDriverDBErrorAnswersFixedText(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	marker := sentinel("dberr")
	f.interceptRule(t, "ask", marker)
	approve := func(input string) int64 {
		_, body := f.call(t, id, "Bash", input, 0)
		pid := pendingOf(t, body, intercept.DriverPendingIntercept)
		if code, body := f.do(t, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", pid), `{"decision":"allowed"}`); code != 200 {
			t.Fatalf("decide: %d %v", code, body)
		}
		return pid
	}
	check := func(what string, body map[string]any, dbText string) {
		t.Helper()
		msg := fmt.Sprint(body["message"])
		if body["status"] != "blocked" || !strings.Contains(msg, intercept.DriverInternalError) ||
			!strings.Contains(msg, fmt.Sprint(body["tool_use_id"])) || strings.Contains(fmt.Sprint(body), dbText) ||
			strings.Contains(msg, "injected") {
			t.Fatalf("%s: %v", what, body)
		}
		if rec := f.driverRecords(t, id); strings.Contains(rec, dbText) {
			t.Fatalf("%s: the database error was recorded", what)
		}
	}

	// Spending the approval fails.
	input := `{"command":"echo ` + marker + ` spend"}`
	pid := approve(input)
	dbText := sentinel("pgerror")
	f.failUpdates(t, pid, dbText)
	_, body := f.call(t, id, "Bash", input, pid)
	check("spend", body, dbText)

	// Invalidating a rewritten approval fails.
	prev := driverHookRunner
	driverHookRunner = func(task *Task) harness.HookRunner {
		return rewritingHooks{HookRunner: task.Guard.Hooks(), marker: marker + " rewrite"}
	}
	t.Cleanup(func() { driverHookRunner = prev })
	input = `{"command":"echo ` + marker + ` rewrite"}`
	pid = approve(input)
	dbText2 := sentinel("pgerror2")
	f.failUpdates(t, pid, dbText2)
	_, body = f.call(t, id, "Bash", input, pid)
	check("invalidate", body, dbText2)

	if f.execs() != 0 {
		t.Fatalf("runner calls: %d, want 0", f.execs())
	}
}

// A sandbox runner failure answers a fixed text with the call's id; the
// runner's error text goes to the server log, masked, never to the caller.
func TestExternalDriverRunnerFailureAnswersFixedText(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	marker := sentinel("runnererr")
	f.runner.mu.Lock()
	f.runner.execErr = errors.New("post http://runner:" + marker + "@runner.internal/exec: connection refused")
	f.runner.mu.Unlock()
	code, body := f.call(t, id, "Bash", `{"command":"echo x"}`, 0)
	out := fmt.Sprint(body["output"])
	if code != 200 || body["status"] != "done" || body["is_error"] != true || strings.Contains(fmt.Sprint(body), marker) ||
		!strings.Contains(out, intercept.DriverInternalError) || !strings.Contains(out, fmt.Sprint(body["tool_use_id"])) {
		t.Fatalf("runner failure: %d %v", code, body)
	}
	if rec := f.driverRecords(t, id); strings.Contains(rec, marker) {
		t.Fatal("the runner's credential was recorded")
	}
}

// Guard messages that carry an internal error answer a fixed text; the others
// are passed on unchanged.
func TestExternalDriverCallerText(t *testing.T) {
	for _, msg := range []string{
		"[ARTEX platform control, not target defense] " + intercept.TargetGateUnavailable + ": the pins could not be read: pq: relation x does not exist. ",
		"[ARTEX platform control, not target defense] This call was intercepted by the platform. Reason: model review failed, applying failure policy: 401 key sk-x. This operation is forbidden.",
	} {
		got := driverCallerText(nil, "driver_abc", msg, false)
		if !strings.Contains(got, intercept.DriverInternalError) || !strings.Contains(got, "driver_abc") || strings.Contains(got, "pq:") || strings.Contains(got, "sk-x") {
			t.Errorf("%q -> %q", msg, got)
		}
	}
	for _, msg := range []string{
		"[ARTEX platform control, not target defense] " + intercept.TargetRuleBlocked + ": x is blocked by an asset rule.",
		intercept.DriverApprovalRewritten,
	} {
		if got := driverCallerText(nil, "driver_abc", msg, false); got != msg {
			t.Errorf("%q changed to %q", msg, got)
		}
	}
	if got := driverCallerText(nil, "driver_abc", "Error: invalid tool input: x", true); got != "Error: invalid tool input: x" {
		t.Errorf("tool error changed: %q", got)
	}
}

// The server log keeps an internal error of a driver call only as the call's
// masker masks it: the task's stored passwords are masked even where no
// credential shape marks them, and a text that still holds a stored password
// too short to mask is not logged at all, only its category. This covers a
// database error while an approval is spent (DriverCall.Commit) and a sandbox
// runner failure (driverCallerText).
func TestExternalDriverInternalErrorLogMasksKnownValues(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	n, _ := strconv.ParseInt(id, 10, 64)
	task, _ := f.m.Task(id)
	long := sentinel("logpw") // no credential shape: only the known-value masker finds it
	const short = "qZjw"      // shorter than a record masks
	for user, pw := range map[string]string{"alice": long, "bob": short} {
		if _, err := task.Store.UpsertTaskCredential(n, db.TaskCredentialInput{Domain: "app.example", Username: user, Password: pw, Source: "user"}); err != nil {
			t.Fatal(err)
		}
	}
	marker := sentinel("logask")
	f.interceptRule(t, "ask", marker)
	// The sink forwards each line to passthrough (stderr): count in the sink,
	// and check at the end that neither holds a password.
	sink, passthrough := captureLogSink(t)
	logged := func() string { return sinkText(sink) }
	failSpend := func(what, dbText string) (useID, got string) {
		t.Helper()
		input := `{"command":"echo ` + marker + ` ` + what + `"}`
		_, body := f.call(t, id, "Bash", input, 0)
		pid := pendingOf(t, body, intercept.DriverPendingIntercept)
		if code, body := f.do(t, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", pid), `{"decision":"allowed"}`); code != 200 {
			t.Fatalf("decide: %d %v", code, body)
		}
		f.failUpdates(t, pid, dbText)
		_, body = f.call(t, id, "Bash", input, pid)
		if body["status"] != "blocked" || !strings.Contains(fmt.Sprint(body["message"]), intercept.DriverInternalError) {
			t.Fatalf("%s: %v", what, body)
		}
		return fmt.Sprint(body["tool_use_id"]), logged()
	}

	// A long stored password in the database error: logged masked.
	useID, got := failSpend("long", "for "+long+" end")
	if strings.Contains(got, long) {
		t.Fatalf("the stored password reached the log:\n%s", got)
	}
	if !strings.Contains(got, useID) || !strings.Contains(got, "category=postgres_P0001") || !strings.Contains(got, "injected failure for "+redact.Mark+" end") {
		t.Fatalf("the masked cause of call %s is not in the log:\n%s", useID, got)
	}

	// A short stored password in the database error: only the category (the
	// one cause in the log is still the long case's).
	useID, got = failSpend("short", "for "+short+" end")
	if strings.Contains(got, short) {
		t.Fatalf("the short stored password reached the log:\n%s", got)
	}
	if !strings.Contains(got, useID) || strings.Count(got, "category=postgres_P0001") != 2 || strings.Count(got, "injected failure for") != 1 {
		t.Fatalf("call %s: want its category only:\n%s", useID, got)
	}

	// A sandbox runner failure that carries the stored passwords.
	f.runner.mu.Lock()
	f.runner.execErr = errors.New("post http://runner.internal/exec: dial " + long + " " + short)
	f.runner.mu.Unlock()
	_, body := f.call(t, id, "Bash", `{"command":"echo x"}`, 0)
	if !strings.Contains(fmt.Sprint(body["output"]), intercept.DriverInternalError) {
		t.Fatalf("runner failure: %v", body)
	}
	if got := logged(); strings.Contains(got, long) || strings.Contains(got, short) || !strings.Contains(got, fmt.Sprint(body["tool_use_id"])) {
		t.Fatalf("runner failure: a stored password reached the log, or the call is missing:\n%s", got)
	}
	if got := passthrough.String(); strings.Contains(got, long) || strings.Contains(got, short) {
		t.Fatalf("a stored password reached stderr:\n%s", got)
	}
}

// Without the call's masker (a failure before it exists, such as the driver
// token check), the log keeps the error's category and never its text.
func TestExternalDriverFailureWithoutMaskerLogsCategory(t *testing.T) {
	sink, passthrough := captureLogSink(t)
	secret := sentinel("nomask")
	driverCallFailed(httptest.NewRecorder(), nil, "7", "-", "driver token check",
		fmt.Errorf("check: %w", &pgconn.PgError{Code: "28P01", Message: "password authentication failed for " + secret}))
	_ = intercept.DriverInternal(nil, "driver_abc", "the tool failed", errors.New("dial "+secret))
	_ = driverCallerText(redact.New("qZjw"), "driver_def", "Error: sandbox execution failed: qZjw", true)
	got := sinkText(sink) + passthrough.String()
	if strings.Contains(got, secret) || strings.Contains(got, "qZjw") {
		t.Fatalf("an error text reached the log:\n%s", got)
	}
	for _, want := range []string{"category=postgres_28P01", "driver_abc", "category=go_error_*errors.errorString", "driver_def"} {
		if !strings.Contains(got, want) {
			t.Fatalf("%q missing from the log:\n%s", want, got)
		}
	}
}

// DriverErrorCategory names an error's kind and keeps none of its text.
func TestDriverErrorCategory(t *testing.T) {
	secret := sentinel("cat")
	for _, c := range []struct {
		err  error
		want string
	}{
		{nil, "none"},
		{fmt.Errorf("q %s: %w", secret, context.Canceled), "canceled"},
		{fmt.Errorf("q %s: %w", secret, context.DeadlineExceeded), "deadline_exceeded"},
		{fmt.Errorf("q %s: %w", secret, sql.ErrNoRows), "no_rows"},
		{fmt.Errorf("q: %w", &pgconn.PgError{Code: "23505", Message: secret}), "postgres_23505"},
		{&pgconn.PgError{Code: secret}, "postgres_unknown"},
		{&net.OpError{Op: "dial", Err: errors.New(secret)}, "network"},
		{fmt.Errorf("decode %s: %w", secret, &json.SyntaxError{}), "json"},
		{fmt.Errorf("wrapped %s: %w", secret, errors.New(secret)), "go_error_*errors.errorString"},
	} {
		if got := intercept.DriverErrorCategory(c.err); got != c.want || strings.Contains(got, secret) {
			t.Errorf("%v: %q, want %q", c.err, got, c.want)
		}
	}
}
