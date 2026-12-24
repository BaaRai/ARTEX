package server

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/harness"
)

// decide answers approval request pid as an operator.
func (f *driverFixture) decide(t *testing.T, pid int64, decision string) {
	t.Helper()
	if code, body := f.do(t, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", pid), `{"decision":"`+decision+`"}`); code != 200 {
		t.Fatalf("decide #%d: %d %v", pid, code, body)
	}
}

// trigger installs a row trigger with the given PL/pgSQL body for the test.
func (f *driverFixture) trigger(t *testing.T, table, event, body string) {
	t.Helper()
	name := fmt.Sprintf("artex_driver_test_%d", time.Now().UnixNano())
	if _, err := f.m.pg.Exec(fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN %s END $$`, name, body)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.pg.Exec(fmt.Sprintf(`DROP FUNCTION IF EXISTS %s() CASCADE`, name)) })
	if _, err := f.m.pg.Exec(fmt.Sprintf(`CREATE TRIGGER %s BEFORE %s ON %s FOR EACH ROW EXECUTE FUNCTION %s()`, name, event, table, name)); err != nil {
		t.Fatal(err)
	}
}

func (f *driverFixture) auditField(t *testing.T, pid int64, field string) string {
	t.Helper()
	var v string
	if err := f.m.pg.QueryRow(`SELECT COALESCE(audit->>$2,'') FROM intercept_pending WHERE id=$1`, pid, field).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// A tool the catalog disables, or takes away from the work agent, is not run
// for an outside agent either.
func TestExternalDriverHonorsToolCatalog(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	if code, body := f.call(t, id, "list_findings", `{}`, 0); code != 200 || body["status"] != "done" {
		t.Fatalf("enabled tool: %d %v", code, body)
	}
	t.Cleanup(func() {
		_, _ = f.m.pg.Exec(`UPDATE tools SET enabled=true WHERE key='list_findings'`)
	})
	if _, err := f.m.pg.Exec(`UPDATE tools SET enabled=false WHERE key='list_findings'`); err != nil {
		t.Fatal(err)
	}
	if code, body := f.call(t, id, "list_findings", `{}`, 0); code != 409 || !strings.Contains(fmt.Sprint(body["error"]), "disabled") {
		t.Fatalf("disabled tool: %d %v, want 409", code, body)
	}
	if code, body := f.call(t, id, "Bash", `{"command":"echo x"}`, 0); code != 200 || body["status"] != "done" {
		t.Fatalf("another tool: %d %v", code, body)
	}
}

// Stored passwords are masked in the records whatever form they take: a short
// one, one used as a JSON key, one sent as a JSON number.
func TestExternalDriverRecordsMaskKnownValues(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	n, _ := strconv.ParseInt(id, 10, 64)
	task, _ := f.m.Task(id)
	const short, asKey, number = "qZ7w", "correct horse", "48291375"
	for user, pw := range map[string]string{"a": short, "b": asKey, "c": number} {
		if _, err := task.Store.UpsertTaskCredential(n, db.TaskCredentialInput{Domain: "app.example", Username: user, Password: pw, Source: "user"}); err != nil {
			t.Fatal(err)
		}
	}
	f.runner.mu.Lock()
	f.runner.execResp = sandbox.ExecResponse{Stdout: "login with " + short + " ok\n"}
	f.runner.mu.Unlock()
	code, body := f.call(t, id, "Bash", `{"command":"login -p `+short+`"}`, 0)
	if code != 200 || !strings.Contains(fmt.Sprint(body["output"]), short) {
		t.Fatalf("call: %d %v", code, body)
	}
	// Recorded before the input is validated, whether the tool takes it or not.
	if code, body := f.call(t, id, "Bash", `{"command":"echo x","`+asKey+`":1,"pin":`+number+`}`, 0); code != 200 {
		t.Fatalf("call: %d %v", code, body)
	}
	rec := f.driverRecords(t, id)
	for _, v := range []string{short, asKey, number} {
		if strings.Contains(rec, v) {
			t.Errorf("stored password %q recorded", v)
		}
	}
	if !strings.Contains(rec, "login with [redacted] ok") {
		t.Errorf("the record lost the text around the masked value")
	}
}

// A call cancelled while its approval is being spent does not start the tool.
func TestExternalDriverCancelledWhileSpending(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	marker := sentinel("spendcancel")
	f.interceptRule(t, "ask", marker)
	input := `{"command":"echo ` + marker + `"}`
	_, body := f.call(t, id, "Bash", input, 0)
	pid := pendingOf(t, body, intercept.DriverPendingIntercept)
	f.decide(t, pid, "allowed")

	// Hold the row, so the call waits inside the update that spends it.
	tx, err := f.m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SELECT 1 FROM intercept_pending WHERE id=$1 FOR UPDATE`, pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan driverCallResult, 1)
	go func() {
		code, body := f.call(t, id, "Bash", input, pid)
		done <- driverCallResult{code: code, body: body}
	}()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		var waiting int
		if err := f.m.pg.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE 'UPDATE intercept_pending%driver_consumed_at%'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the call never reached the approval")
		}
	}
	if code, body := f.do(t, "POST", "/api/tasks/"+id+"/control", `{"action":"pause"}`); code != 200 {
		t.Fatalf("pause: %d %v", code, body)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if r := waitResult(t, done); r.code != 200 || r.body["status"] != "cancelled" {
		t.Fatalf("cancelled call: %d %v", r.code, r.body)
	}
	if f.execs() != 0 {
		t.Fatal("the tool ran after the call was cancelled")
	}
	if st := f.auditField(t, pid, "execution_status"); st == "succeeded" || st == "failed" {
		t.Fatalf("the approval says the tool ran: %q", st)
	}
}

// The approval of a target alone does not answer a tool ask that applies later.
// A row that carried the ask (merged_ask) does.
func TestExternalDriverTargetApprovalAnswersNoAsk(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	marker := sentinel("targetonly")
	input := `{"command":"curl -s http://203.0.113.20/` + marker + `"}`
	_, body := f.call(t, id, "Bash", input, 0)
	target := pendingOf(t, body, intercept.DriverPendingTarget)
	f.decide(t, target, "allowed")

	f.interceptRule(t, "ask", marker)
	if code, body := f.call(t, id, "Bash", input, target); code != 200 || body["status"] != "blocked" {
		t.Fatalf("target approval used for an ask: %d %v, want blocked", code, body)
	}
	if f.execs() != 0 {
		t.Fatal("the runner was called")
	}

	// The lane opens no merged request itself: the flag is set on the row.
	if _, err := f.m.pg.Exec(`UPDATE intercept_pending SET audit=audit||'{"merged_ask":true}' WHERE id=$1`, target); err != nil {
		t.Fatal(err)
	}
	if code, body := f.call(t, id, "Bash", input, target); code != 200 || body["status"] != "done" {
		t.Fatalf("merged approval: %d %v", code, body)
	}
	if f.execs() != 1 {
		t.Fatalf("runner calls: %d, want 1", f.execs())
	}

	// A new target under the ask rule takes two approvals, one after the other.
	input = `{"command":"curl -s http://203.0.113.21/` + marker + `"}`
	_, body = f.call(t, id, "Bash", input, 0)
	f.decide(t, pendingOf(t, body, intercept.DriverPendingTarget), "allowed")
	_, body = f.call(t, id, "Bash", input, 0)
	ask := pendingOf(t, body, intercept.DriverPendingIntercept)
	f.decide(t, ask, "allowed")
	if code, body := f.call(t, id, "Bash", input, ask); code != 200 || body["status"] != "done" {
		t.Fatalf("ask approved after the target: %d %v", code, body)
	}
	if f.execs() != 2 {
		t.Fatalf("runner calls: %d, want 2", f.execs())
	}
}

// The row of an automatic allow is no operator's approval.
func TestExternalDriverAutomaticAllowIsNoApproval(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	marker := sentinel("autoallow")
	f.interceptRule(t, "allow", marker)
	input := `{"command":"echo ` + marker + `"}`
	if code, body := f.call(t, id, "Bash", input, 0); code != 200 || body["status"] != "done" {
		t.Fatalf("allowed by the rule: %d %v", code, body)
	}
	var row int64
	if err := f.m.pg.QueryRow(`SELECT id FROM intercept_pending WHERE task_id=$1 AND status='allowed' AND decided_by='rule'`, id).Scan(&row); err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.pg.Exec(`DELETE FROM intercept_rules WHERE pattern=$1`, marker); err != nil {
		t.Fatal(err)
	}
	f.interceptRule(t, "ask", marker)
	if code, body := f.call(t, id, "Bash", input, row); code != 200 || body["status"] != "blocked" {
		t.Fatalf("automatic allow used for an ask: %d %v, want blocked", code, body)
	}
	if f.execs() != 1 {
		t.Fatalf("runner calls: %d, want 1", f.execs())
	}
}

// The reason of a URL block quotes the URL: masked in the guard's audit ring,
// and capped in the row's audit.
func TestExternalDriverBlockReasonMaskedAndCapped(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	n, _ := strconv.ParseInt(id, 10, 64)
	if _, err := f.m.pg.Assets().CreateTaskInterceptRule(n, "block", "fuzzy_url", "/blocked-path", "fixture", true); err != nil {
		t.Fatal(err)
	}
	secret := sentinel("urlpw")
	url := "https://u:" + secret + "@app.example/blocked-path/" + strings.Repeat("a/", 50*1024)
	if _, body := f.call(t, id, "WebFetch", `{"url":"`+url+`","prompt":"x"}`, 0); body["status"] != "blocked" || !strings.Contains(fmt.Sprint(body["message"]), intercept.TargetRuleBlocked) {
		t.Fatalf("URL block: %.300v", body)
	}
	task, _ := f.m.Task(id)
	var blocks int
	for _, e := range task.Guard.Audit() {
		if e.Action == "block" {
			blocks++
		}
		if strings.Contains(e.Reason, secret) {
			t.Error("the audit ring keeps the credential of the URL")
		}
	}
	if blocks != 1 {
		t.Fatalf("block entries: %d, want 1", blocks)
	}
	var longest int
	if err := f.m.pg.QueryRow(`SELECT max(greatest(length(reason), length(audit->>'initial_reason'), length(COALESCE(audit->>'decision_reason',''))))
		FROM intercept_pending WHERE task_id=$1`, id).Scan(&longest); err != nil || longest == 0 || longest > 64*1024 {
		t.Fatalf("longest recorded reason: %d %v, want at most 64 KiB", longest, err)
	}
}

// The result of an approved run reaches its row when the first write fails, and
// when the output holds a NUL byte, which jsonb refuses. When every write fails
// the caller still gets the result, the tool is not run again and the log
// names the call.
func TestExternalDriverApprovedResultRecorded(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	marker := sentinel("complete")
	f.interceptRule(t, "ask", marker)
	run := func(what string, before func(pid int64)) (int64, map[string]any) {
		t.Helper()
		input := `{"command":"echo ` + marker + ` ` + what + `"}`
		_, body := f.call(t, id, "Bash", input, 0)
		pid := pendingOf(t, body, intercept.DriverPendingIntercept)
		f.decide(t, pid, "allowed")
		before(pid)
		code, body := f.call(t, id, "Bash", input, pid)
		if code != 200 || body["status"] != "done" {
			t.Fatalf("%s: %d %v", what, code, body)
		}
		return pid, body
	}

	f.runner.mu.Lock()
	f.runner.execResp = sandbox.ExecResponse{Stdout: "before\x00after\n"}
	f.runner.mu.Unlock()
	pid, _ := run("nul", func(int64) {})
	if st := f.auditField(t, pid, "execution_status"); st != "succeeded" {
		t.Fatalf("output with a NUL byte: status %q", st)
	}

	seq := fmt.Sprintf("artex_driver_test_seq_%d", time.Now().UnixNano())
	if _, err := f.m.pg.Exec(`CREATE SEQUENCE ` + seq); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.pg.Exec(`DROP SEQUENCE IF EXISTS ` + seq) })
	pid, _ = run("retry", func(pid int64) {
		f.trigger(t, "intercept_pending", "UPDATE", fmt.Sprintf(
			`IF NEW.id = %d AND NEW.audit->>'execution_status' = 'succeeded' AND nextval('%s') = 1 THEN RAISE EXCEPTION 'injected'; END IF; RETURN NEW;`, pid, seq))
	})
	if st := f.auditField(t, pid, "execution_status"); st != "succeeded" {
		t.Fatalf("after one failed write: status %q", st)
	}

	sink, _ := captureLogSink(t)
	dbText := sentinel("completeerr")
	before := f.execs()
	_, body := run("lost", func(pid int64) {
		f.trigger(t, "intercept_pending", "UPDATE", fmt.Sprintf(
			`IF NEW.id = %d AND NEW.audit->>'execution_status' = 'succeeded' THEN RAISE EXCEPTION 'injected %s'; END IF; RETURN NEW;`, pid, dbText))
	})
	if got := f.execs() - before; got != 1 {
		t.Fatalf("runner calls: %d, want 1", got)
	}
	if log := sinkText(sink); !strings.Contains(log, "was not recorded") || !strings.Contains(log, fmt.Sprint(body["tool_use_id"])) {
		t.Fatalf("the lost result is not in the log:\n%s", log)
	}
}

// An approval store that fails is an internal error, not a rejection: the call
// does not run and answers 500 with a fixed text.
func TestExternalDriverApprovalStoreFailure(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	marker, dbText := sentinel("storefail"), sentinel("storeerr")
	f.interceptRule(t, "ask", marker)
	f.trigger(t, "intercept_pending", "INSERT", fmt.Sprintf(
		`IF NEW.tool_input::text LIKE '%%%s%%' THEN RAISE EXCEPTION 'injected %s'; END IF; RETURN NEW;`, marker, dbText))
	code, body := f.call(t, id, "Bash", `{"command":"echo `+marker+`"}`, 0)
	msg := fmt.Sprint(body["error"])
	if code != 500 || !strings.Contains(msg, intercept.DriverInternalError) || !strings.Contains(msg, "driver_") || strings.Contains(msg, dbText) {
		t.Fatalf("failed request: %d %v, want 500 with a fixed text", code, body)
	}
	if f.execs() != 0 {
		t.Fatal("the runner was called")
	}
}

// A target decided while the call looks for its open request leaves no request
// id. The call names the next target's request, and when there is none it says
// to repeat the call.
func TestExternalDriverSkipsDecidedTarget(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	// The row of the first target is never written, and none is open: what the
	// store answers when an operator decides it in between.
	f.trigger(t, "intercept_pending", "INSERT", fmt.Sprintf(
		`IF NEW.task_id = '%s' AND NEW.target_key LIKE '203.0.113.30:%%' THEN RETURN NULL; END IF; RETURN NEW;`, id))
	_, body := f.call(t, id, "Bash", `{"command":"curl -s http://203.0.113.30/ http://203.0.113.31/"}`, 0)
	pid := pendingOf(t, body, intercept.DriverPendingTarget)
	var key string
	if err := f.m.pg.QueryRow(`SELECT target_key FROM intercept_pending WHERE id=$1`, pid).Scan(&key); err != nil || !strings.HasPrefix(key, "203.0.113.31:") {
		t.Fatalf("pending request of %q, %v", key, err)
	}
	_, body = f.call(t, id, "Bash", `{"command":"curl -s http://203.0.113.30/"}`, 0)
	if body["status"] != "blocked" || body["pending_id"] != nil || !strings.Contains(fmt.Sprint(body["message"]), "repeat the call") {
		t.Fatalf("no open request: %v", body)
	}
	if f.execs() != 0 {
		t.Fatal("the runner was called")
	}
}

// redirectPendingHooks stands for a tool whose redirect opened a target request
// after the guard let the call start.
type redirectPendingHooks struct{ harness.HookRunner }

func (h redirectPendingHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	block, msg, updated := h.HookRunner.PreToolUse(ctx, name, input)
	dc := intercept.DriverCallFromContext(ctx)
	dc.PendingID, dc.PendingKind = 77, intercept.DriverPendingTarget
	return block, msg, updated
}

// A tool that failed because its redirect needs an approval answers pending with
// the request id, and keeps the tool's own text.
func TestExternalDriverRedirectAnswersPending(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	prev := driverHookRunner
	driverHookRunner = func(task *Task) harness.HookRunner { return redirectPendingHooks{task.Guard.Hooks()} }
	t.Cleanup(func() { driverHookRunner = prev })
	f.runner.mu.Lock()
	f.runner.execResp = sandbox.ExecResponse{Stdout: "redirect not followed\n", ExitCode: 1}
	f.runner.mu.Unlock()
	_, body := f.call(t, id, "Bash", `{"command":"echo x"}`, 0)
	if pid := pendingOf(t, body, intercept.DriverPendingTarget); pid != 77 {
		t.Fatalf("pending id %d", pid)
	}
	if body["is_error"] != true || !strings.Contains(fmt.Sprint(body["output"]), "redirect not followed") {
		t.Fatalf("the tool's text is lost: %v", body)
	}
}

// A NUL in the input does not stop the approval request.
func TestExternalDriverNULInputPending(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	_, body := f.call(t, id, "WebFetch", `{"url":"https://out-of-scope.example/","prompt":"a\u0000b"}`, 0)
	pendingOf(t, body, intercept.DriverPendingTarget)
}

// A tool's database error answers a fixed text.
func TestExternalDriverToolStoreErrorAnswersFixedText(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	marker, dbText := sentinel("fact"), sentinel("facterr")
	f.trigger(t, "exploration_nodes", "INSERT", fmt.Sprintf(
		`IF NEW.payload::text LIKE '%%%s%%' THEN RAISE EXCEPTION 'injected %s'; END IF; RETURN NEW;`, marker, dbText))
	code, body := f.call(t, id, "record_fact", `{"facts":[{"summary":"`+marker+`"}]}`, 0)
	if code != 200 || strings.Contains(fmt.Sprint(body), dbText) || !strings.Contains(fmt.Sprint(body["output"]), intercept.DriverInternalError) {
		t.Fatalf("record_fact on a failing database: %d %v", code, body)
	}
}

// The server's shutdown cancels a call in flight, and no call starts after it.
func TestExternalDriverShutdownCancelsCall(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	entered, _ := f.blockingRunner(id)
	done := f.callAsync(t, id, `{"command":"sleep 600"}`)
	waitEntered(t, entered)
	f.stop()
	if r := waitResult(t, done); r.code != 200 || r.body["status"] != "cancelled" {
		t.Fatalf("call in flight at shutdown: %d %v", r.code, r.body)
	}
	if code, body := f.call(t, id, "Bash", `{"command":"echo x"}`, 0); code != 503 {
		t.Fatalf("call after shutdown: %d %v", code, body)
	}
}

// A finding of an external task is stored and queues nothing for a planner.
func TestExternalDriverFindingQueuesNoPlannerEvent(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	code, body := f.call(t, id, "report_finding", `{"vulnclass":"info","name":"driver finding","severity":"low","summary":"a finding of an outside agent","evidence":"none"}`, 0)
	if code != 200 || body["status"] != "done" || body["is_error"] == true {
		t.Fatalf("report_finding: %d %v", code, body)
	}
	task, _ := f.m.Task(id)
	var findings int
	if err := f.m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='finding'`, task.ExpID).Scan(&findings); err != nil || findings != 1 {
		t.Fatalf("findings stored: %d %v", findings, err)
	}
	task.trigMu.Lock()
	defer task.trigMu.Unlock()
	if len(task.pendingTriggers) != 0 {
		t.Fatalf("planner events queued: %+v", task.pendingTriggers)
	}
}

// A create request with a bad credential leaves no task behind: its driver token
// would never reach the caller.
func TestExternalDriverCreateBadCredentialLeavesNoTask(t *testing.T) {
	f := newDriverFixture(t)
	name := sentinel("badcred")
	code, body := f.do(t, "POST", "/api/tasks", `{"description":"`+name+`","goal":"`+gateTestGoal+`","driver":"external","credentials":[{"domain":"app.example","username":"","password":"x"}]}`)
	if code != 400 || body["driver_token"] != nil {
		t.Fatalf("create: %d %v, want 400", code, body)
	}
	var tasks int
	if err := f.m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE description=$1`, name).Scan(&tasks); err != nil || tasks != 0 {
		t.Fatalf("tasks left behind: %d %v", tasks, err)
	}
}
