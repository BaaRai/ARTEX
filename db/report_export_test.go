package db_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/db/dbtest"
	"github.com/mkilijanek/artex/report"
)

// These tests run the report snapshot against a throwaway database. They live in
// the external test package because the lineage rules (package report) import db.
// All data is synthetic.

const reportDeadline = 2 * time.Minute

func newReportDB(t *testing.T, label string) (*db.DB, *dbtest.Temp) {
	t.Helper()
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), label)
	d, err := db.Open(tmp.DSN)
	if err != nil {
		t.Fatalf("open temporary database: %s", dbtest.AtomicErrorSummary(err))
	}
	t.Cleanup(func() { d.Close() })
	return d, tmp
}

func rexec(t *testing.T, d *db.DB, query string, args ...any) {
	t.Helper()
	if _, err := d.Exec(query, args...); err != nil {
		t.Fatalf("exec failed (%s): %v", strings.Fields(query)[0], err)
	}
}

func rid(t *testing.T, d *db.DB, query string, args ...any) int64 {
	t.Helper()
	var id int64
	if err := d.QueryRow(query, args...).Scan(&id); err != nil {
		t.Fatalf("query failed (%s): %v", strings.Fields(query)[0], err)
	}
	return id
}

func newReportTask(t *testing.T, d *db.DB, name string) (taskID, expID int64) {
	t.Helper()
	task, err := d.CreateTaskWithOptions("Synthetic description "+name, "Synthetic goal "+name, db.TaskCreateOptions{Name: name})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	return task.ID, task.ExplorationID
}

func beginReport(t *testing.T, d *db.DB, taskID int64) *db.ReportSnapshot {
	t.Helper()
	s, err := d.BeginReportSnapshot(context.Background(), taskID, reportDeadline)
	if err != nil {
		t.Fatalf("begin snapshot: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func reportAct(t *testing.T, es *db.ExplorationStore, node int64, worker, kind, tool, toolUseID, summary, detail string, isErr bool) int64 {
	t.Helper()
	a := db.Activity{Worker: worker, Kind: kind, Tool: tool, ToolUseID: toolUseID, Summary: summary, Detail: detail, IsError: isErr}
	if node != 0 {
		a.NodeID = &node
	}
	id, err := es.AppendActivity(a)
	if err != nil {
		t.Fatalf("append activity: %v", err)
	}
	return id
}

func link(t *testing.T, es *db.ExplorationStore, from int64, rel string, to int64) {
	t.Helper()
	if err := es.Link(from, rel, to); err != nil {
		t.Fatalf("link %d -%s-> %d: %v", from, rel, to, err)
	}
}

func addNode(t *testing.T, es *db.ExplorationStore, kind, state, summary string) int64 {
	t.Helper()
	id, err := es.AddNode(kind, map[string]any{"summary": summary}, 1, state, "planner", nil)
	if err != nil {
		t.Fatalf("add %s node: %v", kind, err)
	}
	return id
}

func addFinding(t *testing.T, d *db.DB, taskID, nodeID int64, severity, name string) int64 {
	t.Helper()
	id, err := d.AddFinding(taskID, nodeID, "synthetic-class", name, severity, "summary of "+name, "evidence of "+name, "worker-1", nil)
	if err != nil {
		t.Fatalf("add finding: %v", err)
	}
	return id
}

func ids(list ...int64) []int64 { return list }

func sameIDs(t *testing.T, what string, got, want []int64) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("%s: got %v, want %v", what, got, want)
	}
}

func mustTime(t *testing.T, what string, tm time.Time) {
	t.Helper()
	if tm.IsZero() || tm.Location() != time.UTC {
		t.Fatalf("%s: time %v is not a non-zero UTC time", what, tm)
	}
}

// ---------------------------------------------------------------- the task row

func TestReportSnapshotRejectsMissingDeletedAndArchivedTasks(t *testing.T) {
	d, _ := newReportDB(t, "rptnf")
	live, _ := newReportTask(t, d, "live")
	deleted, _ := newReportTask(t, d, "deleted")
	archived, _ := newReportTask(t, d, "archived")
	rexec(t, d, `UPDATE tasks SET deleted_at=now() WHERE id=$1`, deleted)
	rexec(t, d, `UPDATE tasks SET archived_at=now() WHERE id=$1`, archived)

	for name, id := range map[string]int64{"missing": live + 9000, "deleted": deleted, "archived": archived} {
		s, err := d.BeginReportSnapshot(context.Background(), id, reportDeadline)
		if !errors.Is(err, db.ErrReportTaskNotFound) {
			if s != nil {
				s.Close()
			}
			t.Fatalf("%s task: got %v, want ErrReportTaskNotFound", name, err)
		}
	}
	s := beginReport(t, d, live)
	if s.Task().ID != live {
		t.Fatalf("task id: got %d, want %d", s.Task().ID, live)
	}
}

func TestReportSnapshotReadsTheTaskRow(t *testing.T) {
	d, _ := newReportDB(t, "rpttask")
	src1, _ := newReportTask(t, d, "source one")
	src2, _ := newReportTask(t, d, "source two")
	task, err := d.CreateTaskWithOptions("Synthetic description", "Synthetic goal", db.TaskCreateOptions{
		Name: "report task", SourceTaskIDs: []int64{src2, src1}, TimeoutSeconds: 90,
	})
	if err != nil {
		t.Fatal(err)
	}
	rexec(t, d, `UPDATE explorations SET round_no=7 WHERE id=$1`, task.ExplorationID)
	rexec(t, d, `UPDATE tasks SET parent_ref='ref-1', first_run_at='2026-02-03 04:05:06+02' WHERE id=$1`, task.ID)

	got := beginReport(t, d, task.ID).Task()
	if got.ID != task.ID || got.Name != "report task" || got.Description != "Synthetic description" || got.Goal != "Synthetic goal" {
		t.Fatalf("task row: %+v", got)
	}
	if got.ExplorationID != task.ExplorationID || got.ExplorationStatus != "open" || got.RoundNo != 7 || got.TimeoutSeconds != 90 {
		t.Fatalf("exploration fields: %+v", got)
	}
	sameIDs(t, "source task ids", got.SourceTaskIDs, ids(src1, src2))
	if got.ParentRef != "ref-1" || got.CategoryID != nil || got.CompanyID != nil || got.DeadlineAt != nil || got.CompletedAt != nil {
		t.Fatalf("nullable fields: %+v", got)
	}
	if got.FirstRunAt == nil || got.FirstRunAt.Location() != time.UTC || got.FirstRunAt.Hour() != 2 {
		t.Fatalf("first_run_at is not converted to UTC: %v", got.FirstRunAt)
	}
	mustTime(t, "created_at", got.CreatedAt)
	mustTime(t, "updated_at", got.UpdatedAt)
}

// ---------------------------------------------------------------- findings

func TestReportSnapshotFindingsAreTaskScopedAndRanked(t *testing.T) {
	d, _ := newReportDB(t, "rptfind")
	a, expA := newReportTask(t, d, "A")
	b, _ := newReportTask(t, d, "B")
	es := d.Exploration(expA)
	node := addNode(t, es, "finding", "confirmed", "finding node")

	fHigh := addFinding(t, d, a, node, "High", "Synthetic finding A")
	fCrit := addFinding(t, d, a, 0, "critical", "Synthetic finding B")
	fHigh2 := addFinding(t, d, a, 0, "high", "Synthetic finding C")
	fMed := addFinding(t, d, a, 0, "Medium", "Synthetic finding D")
	fLow := addFinding(t, d, a, 0, "LOW", "Synthetic finding E")
	fOther := addFinding(t, d, a, 0, "Informational", "Synthetic finding F")
	fBlank := addFinding(t, d, a, 0, "", "")
	other := addFinding(t, d, b, 0, "critical", "Synthetic finding of another task")
	loose := addFinding(t, d, 0, 0, "critical", "Synthetic finding without a task")
	_, _ = other, loose
	rexec(t, d, `UPDATE findings SET status='fixed', ticket_id='TCK-1', report='report text', asset_ids='[3,4]', evidence_version=5, report_evidence_version=2 WHERE id=$1`, fHigh)

	got, err := beginReport(t, d, a).Findings()
	if err != nil {
		t.Fatal(err)
	}
	var order []int64
	for _, f := range got {
		order = append(order, f.ID)
	}
	// Rank: critical, high (case-insensitive), medium, low, everything else; ties by id.
	sameIDs(t, "finding order", order, ids(fCrit, fHigh, fHigh2, fMed, fLow, fOther, fBlank))

	f := got[1]
	if f.TaskID == nil || *f.TaskID != a || f.NodeID == nil || *f.NodeID != node {
		t.Fatalf("task/node ids: %+v", f)
	}
	if f.Severity != "High" || f.Name != "Synthetic finding A" || f.VulnClass != "synthetic-class" || f.Status != "fixed" ||
		f.TicketID != "TCK-1" || f.Report != "report text" || f.Evidence != "evidence of Synthetic finding A" ||
		f.Summary != "summary of Synthetic finding A" || f.Worker != "worker-1" {
		t.Fatalf("columns: %+v", f)
	}
	sameIDs(t, "asset ids", f.AssetIDs, ids(3, 4))
	if f.EvidenceVersion != 5 || f.ReportEvidenceVersion != 2 || f.TrafficCount != 0 {
		t.Fatalf("versions: %+v", f)
	}
	mustTime(t, "created_at", f.CreatedAt)
	if got[0].NodeID != nil {
		t.Fatalf("a finding without a node must have a nil node id: %+v", got[0])
	}
}

// ---------------------------------------------------------------- retests

func insertRetest(t *testing.T, d *db.DB, findingID int64, withConv bool, status, verdict, notes string, started, finished string) int64 {
	t.Helper()
	var conv any
	if withConv {
		conv = rid(t, d, `INSERT INTO conversations(agent_key,title) VALUES ($1,'Synthetic retest') RETURNING id`, db.FindingRetestAgentKey)
	}
	startedAt, finishedAt := sql.NullString{}, sql.NullString{}
	if started != "" {
		startedAt = sql.NullString{String: started, Valid: true}
	}
	if finished != "" {
		finishedAt = sql.NullString{String: finished, Valid: true}
	}
	return rid(t, d, `INSERT INTO finding_retests(finding_id, conversation_id, status, verdict, notes, snapshot, summary, evidence, error, started_at, finished_at)
VALUES ($1,$2,$3,$4,$5,'{"secret_snapshot":"must not be read"}','summary '||$5,'evidence '||$5,'',$6::timestamptz,$7::timestamptz) RETURNING id`,
		findingID, conv, status, verdict, notes, startedAt, finishedAt)
}

func TestReportSnapshotRetestsLatestAndLatestCompleted(t *testing.T) {
	d, _ := newReportDB(t, "rptretest")
	a, _ := newReportTask(t, d, "A")
	b, _ := newReportTask(t, d, "B")

	none := addFinding(t, d, a, 0, "low", "no retests")
	pending := addFinding(t, d, a, 0, "low", "only pending")
	failedAfter := addFinding(t, d, a, 0, "low", "completed then failed")
	stoppedAfter := addFinding(t, d, a, 0, "low", "completed then stopped")
	runningAfter := addFinding(t, d, a, 0, "low", "completed then running")
	twice := addFinding(t, d, a, 0, "low", "completed twice")
	foreign := addFinding(t, d, b, 0, "low", "other task")

	rPending := insertRetest(t, d, pending, true, "pending", "", "p1", "", "")
	c1 := insertRetest(t, d, failedAfter, true, "completed", "reproduced", "f1", "2026-03-01 10:00:00+00", "2026-03-01 10:05:00+00")
	f2 := insertRetest(t, d, failedAfter, false, "failed", "", "f2", "2026-03-02 10:00:00+00", "2026-03-02 10:01:00+00")
	c3 := insertRetest(t, d, stoppedAfter, true, "completed", "fixed", "s1", "2026-03-01 10:00:00+00", "2026-03-01 10:02:00+00")
	s4 := insertRetest(t, d, stoppedAfter, true, "stopped", "", "s2", "2026-03-02 10:00:00+00", "")
	c5 := insertRetest(t, d, runningAfter, true, "completed", "inconclusive", "r1", "2026-03-01 10:00:00+00", "2026-03-01 10:02:00+00")
	r6 := insertRetest(t, d, runningAfter, true, "running", "", "r2", "2026-03-02 10:00:00+00", "")
	c7 := insertRetest(t, d, twice, true, "completed", "reproduced", "t1", "2026-03-01 10:00:00+00", "2026-03-01 11:00:00+00")
	c8 := insertRetest(t, d, twice, true, "completed", "fixed", "t2", "2026-03-02 10:00:00+00", "2026-03-02 11:00:00+00")
	rForeign := insertRetest(t, d, foreign, true, "completed", "fixed", "x", "", "")

	s := beginReport(t, d, a)
	all, err := s.Retests()
	if err != nil {
		t.Fatal(err)
	}
	var order []int64
	for _, r := range all {
		order = append(order, r.ID)
		if r.ID == rForeign {
			t.Fatal("a retest of another task was returned")
		}
		if len(r.Snapshot) != 0 {
			t.Fatalf("retest %d carries its snapshot", r.ID)
		}
		mustTime(t, "retest created_at", r.CreatedAt)
	}
	// (finding id, retest id) order.
	sameIDs(t, "retest order", order, ids(rPending, c1, f2, c3, s4, c5, r6, c7, c8))
	if r := all[1]; r.Verdict != "reproduced" || r.Notes != "f1" || r.Summary != "summary f1" || r.Evidence != "evidence f1" ||
		r.ConversationID == nil || r.StartedAt == nil || r.FinishedAt == nil || r.FinishedAt.Location() != time.UTC {
		t.Fatalf("completed retest columns: %+v", r)
	}
	if r := all[2]; r.ConversationID != nil || r.Status != "failed" {
		t.Fatalf("retest without conversation: %+v", r)
	}
	if r := all[4]; r.FinishedAt != nil || r.StartedAt == nil {
		t.Fatalf("stopped retest times: %+v", r)
	}

	sums, err := s.RetestSummaries()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := sums[none]; ok {
		t.Fatal("a finding without retests has a summary")
	}
	if _, ok := sums[foreign]; ok {
		t.Fatal("a finding of another task has a summary")
	}
	type want struct {
		count           int
		latest          int64
		latestCompleted int64 // 0: none
	}
	cases := map[int64]want{
		pending:      {1, rPending, 0},
		failedAfter:  {2, f2, c1},
		stoppedAfter: {2, s4, c3},
		runningAfter: {2, r6, c5},
		twice:        {2, c8, c8},
	}
	for fid, w := range cases {
		got, ok := sums[fid]
		if !ok {
			t.Fatalf("finding %d: no summary", fid)
		}
		if got.FindingID != fid || got.Count != w.count || got.Latest.ID != w.latest {
			t.Fatalf("finding %d: got count=%d latest=%d, want %+v", fid, got.Count, got.Latest.ID, w)
		}
		if w.latestCompleted == 0 {
			if got.LatestCompleted != nil {
				t.Fatalf("finding %d: unexpected completed retest %d", fid, got.LatestCompleted.ID)
			}
			continue
		}
		if got.LatestCompleted == nil || got.LatestCompleted.ID != w.latestCompleted {
			t.Fatalf("finding %d: latest completed is %+v, want %d", fid, got.LatestCompleted, w.latestCompleted)
		}
	}
	if sums[failedAfter].Latest.Status != "failed" || sums[twice].LatestCompleted.Verdict != "fixed" {
		t.Fatalf("summary content: %+v / %+v", sums[failedAfter].Latest, sums[twice].LatestCompleted)
	}
	if len(sums[failedAfter].Latest.Snapshot) != 0 {
		t.Fatal("a retest summary carries its snapshot")
	}
}

// ---------------------------------------------------------------- credentials, secrets

func TestReportSnapshotCredentialsHaveNoPassword(t *testing.T) {
	d, _ := newReportDB(t, "rptcred")
	a, _ := newReportTask(t, d, "A")
	b, _ := newReportTask(t, d, "B")
	if _, err := d.UpsertTaskCredential(a, db.TaskCredentialInput{Domain: "example.com", Username: "alice", Password: "Current-Pass-1!", Source: "agent", Note: "note one"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertTaskCredential(a, db.TaskCredentialInput{Domain: "example.org", Username: "bob", Password: "short", Source: "agent"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertTaskCredential(a, db.TaskCredentialInput{Domain: "example.org", Username: "carol", Source: "user"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertTaskCredential(b, db.TaskCredentialInput{Domain: "example.com", Username: "mallory", Password: "Other-Task-Pass-9!", Source: "agent"}); err != nil {
		t.Fatal(err)
	}

	got, err := beginReport(t, d, a).Credentials()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d credentials: %+v", len(got), got)
	}
	for i := 1; i < len(got); i++ {
		if got[i].ID <= got[i-1].ID {
			t.Fatalf("credentials are not in id order: %+v", got)
		}
	}
	byUser := map[string]db.ReportCredential{}
	for _, c := range got {
		byUser[c.Username] = c
		mustTime(t, "credential created_at", c.CreatedAt)
		mustTime(t, "credential updated_at", c.UpdatedAt)
	}
	if c := byUser["alice"]; !c.PasswordPresent || c.PasswordLen != len("Current-Pass-1!") || c.Source != "agent" || c.Note != "note one" || c.Domain != "example.com" {
		t.Fatalf("alice: %+v", c)
	}
	if c := byUser["bob"]; !c.PasswordPresent || c.PasswordLen != 5 {
		t.Fatalf("bob: %+v", c)
	}
	if c := byUser["carol"]; c.PasswordPresent || c.PasswordLen != 0 || c.Source != "user" {
		t.Fatalf("carol: %+v", c)
	}
	if _, ok := byUser["mallory"]; ok {
		t.Fatal("a credential of another task was returned")
	}
	if strings.Contains(fmt.Sprintf("%+v", got), "Current-Pass") {
		t.Fatal("the credential listing carries a password")
	}
}

// secretsFixture plants the three payload shapes in both activity tables: one
// rotated password, one deleted credential, and the same shapes in another task.
type secretsFixture struct {
	a, b        int64
	aliceID     int64
	rotatedOld  string
	deletedPass string
	convPass    string
	bPass       string
}

func buildSecretsFixture(t *testing.T, d *db.DB) secretsFixture {
	t.Helper()
	f := secretsFixture{
		rotatedOld:  "Rotated-Old-Pass-1!",
		deletedPass: "Deleted-Carol-Pass-2!",
		convPass:    "Conv-List-Pass-3!",
		bPass:       "Task-B-Only-Pass-4!",
	}
	var expA, expB int64
	f.a, expA = newReportTask(t, d, "A")
	f.b, expB = newReportTask(t, d, "B")
	esA, esB := d.Exploration(expA), d.Exploration(expB)
	intent := addNode(t, esA, "intent", "done", "intent of A")
	intentB := addNode(t, esB, "intent", "done", "intent of B")

	save := func(user, pass string) string {
		return fmt.Sprintf(`{"domain":"example.com","username":%q,"password":%q}`, user, pass)
	}
	// alice: saved, rotated, current password differs.
	reportAct(t, esA, intent, "work#1", "tool_use", "save_task_credential", "s1", "save_task_credential", save("alice", f.rotatedOld), false)
	reportAct(t, esA, intent, "work#1", "tool_result", "save_task_credential", "s1", "saved", `{"ok":true}`, false)
	// carol: saved, then deleted from the task.
	reportAct(t, esA, intent, "work#1", "tool_use", "save_task_credential", "s2", "save_task_credential", save("carol", f.deletedPass), false)
	// A planner row (no node) with an overview result that lists a password.
	reportAct(t, esA, 0, "planner", "tool_result", "graph_overview", "g1", "graph_overview",
		fmt.Sprintf(`{"task_credentials":[{"domain":"example.com","username":"alice","password":%q}]}`, f.rotatedOld), false)
	// A list result in an intent, and a shape that must not be read.
	reportAct(t, esA, intent, "work#1", "tool_result", "list_task_credentials", "l1", "list_task_credentials",
		fmt.Sprintf(`{"credentials":[{"domain":"example.com","username":"carol","password":%q}]}`, f.deletedPass), false)
	reportAct(t, esA, intent, "work#1", "tool_use", "bash", "b1", "bash echo", "echo Rotated-Old-Pass-1!", false)
	reportAct(t, esA, intent, "work#1", "tool_use", "save_task_credential", "s3", "save_task_credential", "{not json", false)
	reportAct(t, esA, intent, "work#1", "tool_use", "save_task_credential", "s4", "", "", false) // NULL detail
	// Task B has its own secret in all shapes.
	reportAct(t, esB, intentB, "work#1", "tool_use", "save_task_credential", "sb", "save_task_credential", save("mallory", f.bPass), false)
	reportAct(t, esB, 0, "planner", "tool_result", "graph_overview", "gb", "graph_overview",
		fmt.Sprintf(`{"task_credentials":[{"domain":"example.com","username":"mallory","password":%q}]}`, f.bPass), false)

	// Current state of the credentials: alice has a new password, carol is gone.
	alice, err := d.UpsertTaskCredential(f.a, db.TaskCredentialInput{Domain: "example.com", Username: "alice", Password: "Current-Pass-Alice-5!", Source: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	f.aliceID = alice.ID
	carol, err := d.UpsertTaskCredential(f.a, db.TaskCredentialInput{Domain: "example.com", Username: "carol", Password: f.deletedPass, Source: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteTaskCredential(f.a, carol.ID); err != nil {
		t.Fatal(err)
	}

	// Retest conversations of both tasks, each with a list result.
	for _, tc := range []struct {
		task int64
		pass string
	}{{f.a, f.convPass}, {f.b, f.bPass}} {
		fid := addFinding(t, d, tc.task, 0, "low", "retested")
		conv := rid(t, d, `INSERT INTO conversations(agent_key,title) VALUES ($1,'Synthetic retest') RETURNING id`, db.FindingRetestAgentKey)
		rexec(t, d, `INSERT INTO finding_retests(finding_id, conversation_id, snapshot) VALUES ($1,$2,'{}')`, fid, conv)
		if _, err := d.AppendConvActivity(conv, db.Activity{Worker: "retester", Kind: "tool_result", Tool: "list_task_credentials", ToolUseID: "c1", Summary: "list",
			Detail: fmt.Sprintf(`{"credentials":[{"domain":"example.com","username":"dave","password":%q}]}`, tc.pass)}); err != nil {
			t.Fatal(err)
		}
		if _, err := d.AppendConvActivity(conv, db.Activity{Worker: "retester", Kind: "text", Summary: "not a credential shape", Detail: tc.pass}); err != nil {
			t.Fatal(err)
		}
	}
	// A conversation that belongs to no retest of A holds a password of its own.
	stray := rid(t, d, `INSERT INTO conversations(agent_key,title) VALUES ('chat','Synthetic chat') RETURNING id`)
	if _, err := d.AppendConvActivity(stray, db.Activity{Kind: "tool_result", Tool: "list_task_credentials", Detail: `{"credentials":[{"username":"x","password":"Stray-Chat-Pass-6!"}]}`}); err != nil {
		t.Fatal(err)
	}
	// LLM profiles: two keys, one empty, one NULL.
	rexec(t, d, `INSERT INTO llm_profiles(name,format,model,api_key) VALUES ('p1','openai','m','key-profile-one-AAAA'),('p2','openai','m','key-profile-two-BBBB'),('p3','openai','m',''),('p4','openai','m',NULL)`)
	return f
}

func TestReportSnapshotSecretSources(t *testing.T) {
	d, _ := newReportDB(t, "rptsec")
	f := buildSecretsFixture(t, d)
	s := beginReport(t, d, f.a)

	src, err := s.SecretSources("env-key-CCCC", "http://proxyuser:proxy-pass-DDDD@192.0.2.9:3128")
	if err != nil {
		t.Fatal(err)
	}
	if src.EnvAPIKey != "env-key-CCCC" || src.EnvProxy != "http://proxyuser:proxy-pass-DDDD@192.0.2.9:3128" {
		t.Fatalf("environment values are not passed through: %+v", src)
	}
	sort.Strings(src.LLMAPIKeys)
	if fmt.Sprint(src.LLMAPIKeys) != "[key-profile-one-AAAA key-profile-two-BBBB]" {
		t.Fatalf("llm keys: %v", src.LLMAPIKeys)
	}
	if len(src.Credentials) != 1 || src.Credentials[0] != (db.ReportCredentialSecret{ID: f.aliceID, Domain: "example.com", Username: "alice", Password: "Current-Pass-Alice-5!"}) {
		t.Fatalf("credentials: %+v", src.Credentials)
	}
}

func TestReportSnapshotHarvestRowsFeedTheScrubber(t *testing.T) {
	d, _ := newReportDB(t, "rptharv")
	f := buildSecretsFixture(t, d)
	s := beginReport(t, d, f.a)

	src, err := s.SecretSources("", "")
	if err != nil {
		t.Fatal(err)
	}
	rs := report.SecretSources{LLMAPIKeys: src.LLMAPIKeys}
	for _, c := range src.Credentials {
		rs.Credentials = append(rs.Credentials, report.CredentialSecret{ID: c.ID, Domain: c.Domain, Username: c.Username, Password: c.Password})
	}
	builder := report.NewScrubberBuilder(rs)

	var rows []db.ReportHarvestRow
	if err := s.ForEachHarvestRow(func(r db.ReportHarvestRow) error {
		rows = append(rows, r)
		builder.Harvest(report.ActivityRow{Kind: r.Kind, Tool: r.Tool, Detail: r.Detail})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Activity of the exploration (save x4 incl. the unparseable and the NULL one,
	// graph_overview, list) then the retest conversation of A (list).
	var shape []string
	for _, r := range rows {
		shape = append(shape, r.Kind+"/"+r.Tool)
	}
	wantShape := []string{
		"tool_use/save_task_credential", "tool_use/save_task_credential", "tool_result/graph_overview", "tool_result/list_task_credentials",
		"tool_use/save_task_credential", "tool_use/save_task_credential", "tool_result/list_task_credentials",
	}
	if fmt.Sprint(shape) != fmt.Sprint(wantShape) {
		t.Fatalf("harvest rows:\n got %v\nwant %v", shape, wantShape)
	}
	for _, r := range rows {
		for _, foreign := range []string{f.bPass, "Stray-Chat-Pass-6!"} {
			if strings.Contains(r.Detail, foreign) {
				t.Fatalf("a row of another task or of an unrelated conversation was harvested: %q", foreign)
			}
		}
	}
	if rows[5].Detail != "" {
		t.Fatalf("a NULL detail must be the empty string: %q", rows[5].Detail)
	}

	scrub, err := builder.Build()
	if err != nil {
		t.Fatal(err)
	}
	check := func(label, in, wantMarker string) {
		t.Helper()
		out, err := scrub.Scrub("x " + in + " y")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, in) || !strings.Contains(out, wantMarker) {
			t.Fatalf("%s: %q -> %q, want marker %q", label, in, out, wantMarker)
		}
	}
	check("rotated password", f.rotatedOld, fmt.Sprintf("[REDACTED:task_credential#%d]", f.aliceID))
	check("deleted credential", f.deletedPass, "[REDACTED:task_credential#old]")
	check("retest conversation", f.convPass, "[REDACTED:task_credential#old]")
	check("current password", "Current-Pass-Alice-5!", fmt.Sprintf("[REDACTED:task_credential#%d]", f.aliceID))
	check("llm key", "key-profile-two-BBBB", "[REDACTED:llm_api_key]")
	// A password that only task B knows is not part of A's list.
	if out, _ := scrub.Scrub(f.bPass); out != f.bPass {
		t.Fatalf("a secret of another task is on the scrub list: %q", out)
	}
}

// ---------------------------------------------------------------- isolation

func TestReportSnapshotIsolatesTasksThatShareAssets(t *testing.T) {
	d, _ := newReportDB(t, "rptiso")
	a, expA := newReportTask(t, d, "A")
	b, expB := newReportTask(t, d, "B")
	esA, esB := d.Exploration(expA), d.Exploration(expB)

	build := func(tag string, task int64, es *db.ExplorationStore) (intent, finding, fid int64) {
		intent = addNode(t, es, "intent", "done", "intent "+tag)
		finding = addNode(t, es, "finding", "confirmed", "finding "+tag)
		link(t, es, intent, "yields", finding)
		fid = addFinding(t, d, task, finding, "high", "Synthetic finding "+tag)
		reportAct(t, es, intent, "work#1", "tool_use", "bash", "u1", "bash "+tag, "echo "+tag, false)
		reportAct(t, es, 0, "planner", "text", "", "", "plan "+tag, "plan detail "+tag, false)
		insertRetest(t, d, fid, true, "completed", "fixed", "retest "+tag, "", "")
		if _, err := d.UpsertTaskCredential(task, db.TaskCredentialInput{Domain: "example.com", Username: "user-" + tag, Password: "Password-" + tag + "-123", Source: "agent"}); err != nil {
			t.Fatal(err)
		}
		return
	}
	intentA, findingA, fidA := build("A", a, esA)
	intentB, findingB, fidB := build("B", b, esB)

	// Assets: a1 link A, a2 task_ids A, a3 both for A, s1 linked to both,
	// s2 task_ids of both, b1 link B.
	asset := func(typ, col, val string, taskIDs []int64) int64 {
		return rid(t, d, fmt.Sprintf(`INSERT INTO assets(type, %s, task_ids) VALUES ($1,$2,$3::bigint[]) RETURNING id`, col), typ, val, fmt.Sprintf("{%s}", joinIDs(taskIDs)))
	}
	a1 := asset("ip", "ip", "192.0.2.1", nil)
	a2 := asset("ip", "ip", "192.0.2.2", []int64{a})
	asset("subdomain", "domain", "a3.example.com", []int64{a})
	s1 := asset("subdomain", "domain", "shared.example.com", nil)
	s2 := rid(t, d, `INSERT INTO assets(type, url, method, task_ids) VALUES ('endpoint','https://example.com/shared','GET',$1::bigint[]) RETURNING id`, fmt.Sprintf("{%d,%d}", a, b))
	b1 := asset("ip", "ip", "192.0.2.3", nil)
	// Writing task_ids makes the database add the link rows. Remove them for
	// a2 and the shared endpoint, so that those two are known by task_ids only;
	// a1 and the shared subdomain are known by link only; a3 by both.
	rexec(t, d, `DELETE FROM task_asset_links WHERE asset_id IN ($1, $2)`, a2, s2)
	for _, l := range []struct{ task, asset int64 }{{a, a1}, {a, s1}, {b, s1}, {b, b1}} {
		rexec(t, d, `INSERT INTO task_asset_links(task_id, asset_id) VALUES ($1,$2)`, l.task, l.asset)
	}

	check := func(me int64, tag string, wantIntent, wantFid, otherIntent, otherFinding int64, wantCounts map[string]int) {
		t.Helper()
		s := beginReport(t, d, me)
		g, err := s.Graph()
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range g.Nodes {
			if n.ID == otherIntent || n.ID == otherFinding {
				t.Fatalf("task %s: node %d of the other task", tag, n.ID)
			}
		}
		for _, e := range g.Edges {
			if e.From == otherIntent || e.To == otherFinding {
				t.Fatalf("task %s: edge of the other task", tag)
			}
		}
		fs, err := s.Findings()
		if err != nil || len(fs) != 1 || fs[0].ID != wantFid {
			t.Fatalf("task %s: findings %+v err=%v", tag, fs, err)
		}
		rs, err := s.Retests()
		if err != nil || len(rs) != 1 || rs[0].FindingID != wantFid || rs[0].Notes != "retest "+tag {
			t.Fatalf("task %s: retests %+v err=%v", tag, rs, err)
		}
		cs, err := s.Credentials()
		if err != nil || len(cs) != 1 || cs[0].Username != "user-"+tag {
			t.Fatalf("task %s: credentials %+v err=%v", tag, cs, err)
		}
		counts, err := s.AssetCountsByType()
		if err != nil || fmt.Sprint(counts) != fmt.Sprint(wantCounts) {
			t.Fatalf("task %s: asset counts %v want %v err=%v", tag, counts, wantCounts, err)
		}
		for _, mode := range []string{db.ReportActivityLinked, db.ReportActivityFull} {
			var details []string
			if err := s.ForEachActivity(mode, ids(wantIntent, otherIntent), func(a db.Activity) error {
				details = append(details, a.Detail)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			// linked asks for the other task's intent too: the exploration filter must still hold.
			if len(details) != 1 || details[0] != "echo "+tag {
				t.Fatalf("task %s, mode %s: activity %v", tag, mode, details)
			}
		}
	}
	// a1 (link), a2 (task_ids), s1 (link) are ip, ip, subdomain; a3 is a subdomain linked and listed once; s2 is an endpoint.
	check(a, "A", intentA, fidA, intentB, findingB, map[string]int{"endpoint": 1, "ip": 2, "subdomain": 2})
	check(b, "B", intentB, fidB, intentA, findingA, map[string]int{"endpoint": 1, "ip": 1, "subdomain": 1})
}

func joinIDs(list []int64) string {
	var parts []string
	for _, id := range list {
		parts = append(parts, fmt.Sprint(id))
	}
	return strings.Join(parts, ",")
}

// ---------------------------------------------------------------- lineage graph and activity

// lineageFx is the synthetic exploration of the lineage tests: an origin fact, a
// chain of two intents to a finding, a second (deleted) intent that yields the
// same fact, a digest that covers it, a goal the finding proves, a follow-up
// intent derived from the finding, an unrelated intent, and an intent and a
// finding node that are hard-deleted afterwards.
type lineageFx struct {
	task, exp                                      int64
	origin, goal, i1, i2, iDel, fu, ix, f1, n      int64
	digest                                         int64
	fFinding, fNodeless, fHard                     int64
	i1Use, i1Res, delUse, delRes                   int64
	i2Use1, i2Res1, i2Null, i2Think, i2RfUse       int64
	i2RfRes, i2Usage, i2Text, i2Use3, fuUse, ixUse int64
	ihUse, planText                                int64
	asset                                          int64
}

func buildLineageFx(t *testing.T, d *db.DB) lineageFx {
	t.Helper()
	var x lineageFx
	x.task, x.exp = newReportTask(t, d, "lineage")
	es := d.Exploration(x.exp)
	var err error
	if x.origin, err = es.OriginFactID(); err != nil || x.origin == 0 {
		t.Fatalf("origin fact: %d %v", x.origin, err)
	}
	x.asset = rid(t, d, `INSERT INTO assets(type, ip) VALUES ('ip','192.0.2.50') RETURNING id`)
	x.goal = addNode(t, es, "goal", "open", "goal")
	var e error
	if x.i1, e = es.AddNode("intent", map[string]any{"summary": "intent one"}, 1, "done", "planner", []int64{x.asset}); e != nil {
		t.Fatal(e)
	}
	x.i2 = addNode(t, es, "intent", "done", "intent two")
	x.iDel = addNode(t, es, "intent", "done", "intent deleted")
	x.fu = addNode(t, es, "intent", "open", "follow-up intent")
	x.ix = addNode(t, es, "intent", "done", "unrelated intent")
	ih := addNode(t, es, "intent", "done", "intent hard-deleted")
	x.f1 = addNode(t, es, "fact", "confirmed", "fact one")
	x.n = addNode(t, es, "finding", "confirmed", "finding node")
	n2 := addNode(t, es, "finding", "confirmed", "finding node hard-deleted")
	x.digest = addNode(t, es, "digest", "active", "digest")
	rexec(t, d, `UPDATE exploration_nodes SET state='deleted', delete_reason='superseded' WHERE id=$1`, x.iDel)

	link(t, es, x.origin, "derived_from", x.i1)
	link(t, es, x.i1, "yields", x.f1)
	link(t, es, x.iDel, "yields", x.f1)
	link(t, es, x.f1, "derived_from", x.i2)
	link(t, es, x.i2, "yields", x.n)
	link(t, es, x.n, "proves", x.goal)
	link(t, es, x.n, "derived_from", x.fu)
	link(t, es, x.digest, "covers", x.f1)
	link(t, es, x.origin, "spawns", x.goal)
	link(t, es, ih, "yields", n2)

	x.fFinding = addFinding(t, d, x.task, x.n, "high", "Synthetic finding A")
	x.fNodeless = addFinding(t, d, x.task, 0, "low", "Synthetic finding B")
	x.fHard = addFinding(t, d, x.task, n2, "medium", "Synthetic finding C")

	use := func(node int64, tool, tuid, detail string) int64 {
		return reportAct(t, es, node, "work#1", "tool_use", tool, tuid, tool+" "+detail, detail, false)
	}
	res := func(node int64, tool, tuid, detail string) int64 {
		return reportAct(t, es, node, "work#1", "tool_result", tool, tuid, "result "+detail, detail, false)
	}
	x.i1Use = use(x.i1, "bash", "a1", "echo i1")
	x.i1Res = res(x.i1, "bash", "a1", "i1")
	x.delUse = use(x.iDel, "bash", "d1", "echo del")
	x.delRes = res(x.iDel, "bash", "d1", "del")
	x.i2Use1 = use(x.i2, "bash", "t1", "echo i2")
	x.i2Res1 = res(x.i2, "bash", "t1", "i2")
	x.i2Null = reportAct(t, es, x.i2, "", "", "", "", "", "", false) // every nullable column NULL
	x.i2Think = reportAct(t, es, x.i2, "work#1", "thinking", "", "", "thinking", "reasoning text", false)
	x.i2RfUse = use(x.i2, "report_finding", "t2", `{"name":"Synthetic finding A"}`)
	x.i2RfRes = res(x.i2, "report_finding", "t2", "recorded")
	x.i2Usage = reportAct(t, es, x.i2, "work#1", "usage", "", "", "usage", "", false)
	x.i2Text = reportAct(t, es, x.i2, "work#1", "text", "", "", "closing words", "closing words in full", false)
	x.i2Use3 = use(x.i2, "bash", "t3", "echo after")
	x.fuUse = use(x.fu, "bash", "f1", "echo follow-up")
	x.ixUse = use(x.ix, "bash", "x1", "echo unrelated")
	x.ihUse = use(ih, "bash", "h1", "echo hard-deleted")
	x.planText = reportAct(t, es, 0, "planner", "text", "", "", "plan", "plan detail", false)

	// Hard delete: the finding node and the intent go; the finding row and the
	// activity rows stay with a NULL reference.
	rexec(t, d, `DELETE FROM exploration_nodes WHERE id IN ($1,$2)`, n2, ih)
	return x
}

func TestReportSnapshotGraphRoundTripsThroughLineage(t *testing.T) {
	d, _ := newReportDB(t, "rptgraph")
	x := buildLineageFx(t, d)
	s := beginReport(t, d, x.task)

	g, err := s.Graph()
	if err != nil {
		t.Fatal(err)
	}
	var nodeIDs []int64
	byID := map[int64]db.ReportNode{}
	for _, n := range g.Nodes {
		nodeIDs = append(nodeIDs, n.ID)
		byID[n.ID] = n
		mustTime(t, "node created_at", n.CreatedAt)
		mustTime(t, "node updated_at", n.UpdatedAt)
		if len(n.Payload) != 0 {
			t.Fatalf("node %d carries its payload", n.ID)
		}
	}
	want := ids(x.origin, x.goal, x.i1, x.i2, x.iDel, x.fu, x.ix, x.f1, x.n, x.digest)
	sort.Slice(want, func(i, j int) bool { return want[i] < want[j] })
	sameIDs(t, "node ids (hard-deleted nodes are gone)", nodeIDs, want)
	if n := byID[x.iDel]; n.State != "deleted" || n.DeleteReason != "superseded" || n.Kind != "intent" || n.Origin != "planner" || n.Owner != "" || n.BlockedReason != "" {
		t.Fatalf("deleted intent: %+v", n)
	}
	if n := byID[x.i1]; len(n.Anchors) != 1 || n.Anchors[0] != x.asset {
		t.Fatalf("anchors of i1: %v", n.Anchors)
	}
	if n := byID[x.i2]; n.Anchors != nil {
		t.Fatalf("anchors of i2: %v", n.Anchors)
	}

	type edge struct {
		from int64
		rel  string
		to   int64
	}
	var edges []edge
	for _, e := range g.Edges {
		edges = append(edges, edge{e.From, e.Rel, e.To})
		mustTime(t, "edge created_at", e.CreatedAt)
	}
	wantEdges := []edge{
		{x.origin, "derived_from", x.i1}, {x.origin, "spawns", x.goal}, {x.i1, "yields", x.f1}, {x.iDel, "yields", x.f1},
		{x.f1, "derived_from", x.i2}, {x.i2, "yields", x.n}, {x.n, "derived_from", x.fu}, {x.n, "proves", x.goal}, {x.digest, "covers", x.f1},
	}
	sort.Slice(wantEdges, func(i, j int) bool {
		a, b := wantEdges[i], wantEdges[j]
		if a.from != b.from {
			return a.from < b.from
		}
		if a.rel != b.rel {
			return a.rel < b.rel
		}
		return a.to < b.to
	})
	if fmt.Sprint(edges) != fmt.Sprint(wantEdges) {
		t.Fatalf("edges:\n got %v\nwant %v", edges, wantEdges)
	}

	// The inputs go to the lineage walk as they are.
	findings, err := s.Findings()
	if err != nil {
		t.Fatal(err)
	}
	pass1, err := report.Resolve(findings, g.DBNodes(), g.DBEdges(), nil)
	if err != nil {
		t.Fatalf("Resolve rejected the snapshot's graph: %v", err)
	}
	lineages := map[int64]report.Lineage{}
	for _, l := range pass1 {
		lineages[l.FindingID] = l
	}

	l := lineages[x.fFinding]
	type reach struct {
		depth int
		role  string
		via   string
		from  int64
		state string
	}
	got := map[int64]reach{}
	for _, n := range l.Nodes {
		got[n.NodeID] = reach{n.Depth, n.Role, n.ViaRel, n.FromNodeID, n.State}
	}
	wantReach := map[int64]reach{
		x.n:      {0, report.RoleFinding, "", 0, "confirmed"},
		x.i2:     {1, report.RoleProducingIntent, "yields", x.n, "done"},
		x.f1:     {2, report.RoleAncestorFact, "derived_from", x.i2, "confirmed"},
		x.i1:     {3, report.RoleAncestorIntent, "yields", x.f1, "done"},
		x.iDel:   {3, report.RoleAncestorIntent, "yields", x.f1, "deleted"},
		x.origin: {4, report.RoleAncestorFact, "derived_from", x.i1, "origin"},
	}
	if fmt.Sprint(got) != fmt.Sprint(wantReach) {
		t.Fatalf("lineage nodes:\n got %v\nwant %v", got, wantReach)
	}
	if l.DependencyStatus != report.DependencyNoSteps {
		t.Fatalf("pass 1 has no activity yet: status %q", l.DependencyStatus)
	}
	sameIDs(t, "followup intents", l.FollowupIntentIDs, ids(x.fu))
	sameIDs(t, "proved goals", l.ProvedGoalNodeIDs, ids(x.goal))
	sameIDs(t, "producing intents", l.ProducingIntentIDs, ids(x.i2))

	if l := lineages[x.fNodeless]; l.DependencyStatus != report.DependencyNoNode {
		t.Fatalf("finding without a node: %q", l.DependencyStatus)
	}
	var hard db.DBFinding
	for _, f := range findings {
		if f.ID == x.fHard {
			hard = f
		}
	}
	if hard.NodeID != nil {
		t.Fatalf("hard-deleted node: the finding still references node %d", *hard.NodeID)
	}
	if l := lineages[x.fHard]; l.DependencyStatus != report.DependencyNoNode {
		t.Fatalf("finding of a hard-deleted node: %q", l.DependencyStatus)
	}
}

func TestReportSnapshotNodePayloadsAndStats(t *testing.T) {
	d, _ := newReportDB(t, "rptnodes")
	x := buildLineageFx(t, d)
	s := beginReport(t, d, x.task)

	if _, err := s.Graph(); err != nil {
		t.Fatal(err)
	}
	stats, err := s.ActivityNodeStats()
	if err != nil {
		t.Fatal(err)
	}
	// i2: null, rf use/res, text, use3, use1, res1 (thinking and usage rows are not counted).
	if st := stats[x.i2]; st.Rows != 7 || st.FirstID != x.i2Use1 || st.LastID != x.i2Use3 {
		t.Fatalf("i2 stats: %+v", st)
	}
	if st := stats[x.i1]; st.Rows != 2 || st.FirstID != x.i1Use || st.LastID != x.i1Res {
		t.Fatalf("i1 stats: %+v", st)
	}
	if _, ok := stats[x.goal]; ok {
		t.Fatal("a node without activity has stats")
	}

	var got []int64
	payloads := map[int64]string{}
	if err := s.ForEachNodePayload(func(id int64, payload string) error {
		got = append(got, id)
		payloads[id] = payload
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want := ids(x.origin, x.goal, x.i1, x.i2, x.iDel, x.fu, x.ix, x.f1, x.n, x.digest)
	sort.Slice(want, func(i, j int) bool { return want[i] < want[j] })
	sameIDs(t, "payload order", got, want)
	if !strings.Contains(payloads[x.i1], `"summary": "intent one"`) {
		t.Fatalf("payload of i1: %q", payloads[x.i1])
	}
}

func TestReportSnapshotActivitySetsKeepNullColumns(t *testing.T) {
	d, _ := newReportDB(t, "rptact")
	x := buildLineageFx(t, d)
	s := beginReport(t, d, x.task)

	g, err := s.Graph()
	if err != nil {
		t.Fatal(err)
	}
	findings, err := s.Findings()
	if err != nil {
		t.Fatal(err)
	}
	pass1, err := report.Resolve(findings, g.DBNodes(), g.DBEdges(), nil)
	if err != nil {
		t.Fatal(err)
	}
	// The lineage intents of every finding.
	seen := map[int64]bool{}
	var intents []int64
	for _, l := range pass1 {
		for _, n := range l.Nodes {
			if n.Kind == "intent" && !seen[n.NodeID] {
				seen[n.NodeID] = true
				intents = append(intents, n.NodeID)
			}
		}
	}
	sort.Slice(intents, func(i, j int) bool { return intents[i] < intents[j] })
	sameIDs(t, "lineage intents", intents, ids(x.i1, x.i2, x.iDel))

	narrow, err := s.NarrowActivity(intents)
	if err != nil {
		t.Fatal(err)
	}
	wantLinked := ids(x.i1Use, x.i1Res, x.delUse, x.delRes, x.i2Use1, x.i2Res1, x.i2Null, x.i2RfUse, x.i2RfRes, x.i2Text, x.i2Use3)
	var narrowIDs []int64
	for _, a := range narrow {
		narrowIDs = append(narrowIDs, a.ID)
		if a.Detail != "" || len(a.Metadata) != 0 {
			t.Fatalf("narrow row %d carries a payload", a.ID)
		}
		if a.NodeID == nil {
			t.Fatalf("narrow row %d has no node", a.ID)
		}
		mustTime(t, "narrow created_at", a.CreatedAt)
	}
	// The row with every nullable column NULL is kept; thinking and usage rows are not.
	sameIDs(t, "narrow rows", narrowIDs, wantLinked)
	for _, a := range narrow {
		if a.ID == x.i2Null && (a.Kind != "" || a.Worker != "" || a.Tool != "" || a.ToolUseID != "" || a.Summary != "") {
			t.Fatalf("NULL columns must be the empty value: %+v", a)
		}
		if a.ID == x.i2Use1 && (a.Kind != "tool_use" || a.Tool != "bash" || a.ToolUseID != "t1" || a.Summary != "bash echo i2" || a.IsError) {
			t.Fatalf("narrow tool_use: %+v", a)
		}
	}

	// Second walk with the narrow rows: steps, pairing and phase by id.
	pass2, err := report.Resolve(findings, g.DBNodes(), g.DBEdges(), narrow)
	if err != nil {
		t.Fatal(err)
	}
	var l report.Lineage
	for _, c := range pass2 {
		if c.FindingID == x.fFinding {
			l = c
		}
	}
	if l.DependencyStatus != report.DependencyOK || l.AnchorMethod != report.AnchorReportFindingCall || l.AnchorActivityID != x.i2RfUse {
		t.Fatalf("lineage status=%s anchor=%d/%s", l.DependencyStatus, l.AnchorActivityID, l.AnchorMethod)
	}
	type step struct {
		id     int64
		phase  string
		paired int64
	}
	var steps []step
	for _, st := range l.Steps {
		steps = append(steps, step{st.Activity.ID, st.Phase, st.PairedActivityID})
	}
	wantSteps := []step{
		{x.i1Use, report.PhaseBefore, x.i1Res}, {x.i1Res, report.PhaseBefore, x.i1Use},
		{x.delUse, report.PhaseBefore, x.delRes}, {x.delRes, report.PhaseBefore, x.delUse},
		{x.i2Use1, report.PhaseBefore, x.i2Res1}, {x.i2Res1, report.PhaseBefore, x.i2Use1},
		{x.i2RfUse, report.PhaseBefore, x.i2RfRes}, {x.i2RfRes, report.PhaseAfter, x.i2RfUse},
		{x.i2Use3, report.PhaseAfter, 0},
	}
	if fmt.Sprint(steps) != fmt.Sprint(wantSteps) {
		t.Fatalf("steps:\n got %v\nwant %v", steps, wantSteps)
	}

	collect := func(mode string, in []int64) []db.Activity {
		t.Helper()
		var out []db.Activity
		if err := s.ForEachActivity(mode, in, func(a db.Activity) error {
			out = append(out, a)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	idsOf := func(rows []db.Activity) []int64 {
		var out []int64
		for _, a := range rows {
			out = append(out, a.ID)
		}
		return out
	}

	linked := collect(db.ReportActivityLinked, intents)
	sameIDs(t, "linked rows", idsOf(linked), wantLinked)
	byID := map[int64]db.Activity{}
	for _, a := range linked {
		byID[a.ID] = a
		mustTime(t, "activity created_at", a.CreatedAt)
	}
	if a := byID[x.i2Use1]; a.Detail != "echo i2" || a.Summary != "bash echo i2" || string(a.Metadata) != "{}" {
		t.Fatalf("wide row: %+v", a)
	}
	if a := byID[x.i2Null]; a.Kind != "" || a.Worker != "" || a.Tool != "" || a.ToolUseID != "" || a.Summary != "" || a.Detail != "" || a.NodeID == nil || *a.NodeID != x.i2 {
		t.Fatalf("NULL row: %+v", a)
	}
	if a := byID[x.i2Text]; a.Detail != "closing words in full" || a.Kind != "text" {
		t.Fatalf("text row: %+v", a)
	}

	full := collect(db.ReportActivityFull, nil)
	// Every row that has a node: no thinking/usage, no planner row (no node), no row of the hard-deleted intent.
	sameIDs(t, "full rows", idsOf(full), append(append([]int64(nil), wantLinked...), x.fuUse, x.ixUse))

	if rows := collect(db.ReportActivityLinked, nil); len(rows) != 0 {
		t.Fatalf("linked without intents returned %d rows", len(rows))
	}
	if err := s.ForEachActivity("none", nil, func(db.Activity) error { return nil }); err == nil {
		t.Fatal("an unknown row set must be rejected")
	}
}

// ---------------------------------------------------------------- snapshot behaviour

// One connection in the pool: a query issued while a result set is open, or on
// another connection, would wait forever. The whole export sequence must still
// complete.
func TestReportSnapshotRunsOnASingleConnection(t *testing.T) {
	d, _ := newReportDB(t, "rptone")
	x := buildLineageFx(t, d)
	// Enough rows for several pages in both modes, with one large payload.
	rexec(t, d, `INSERT INTO activity(exploration_id, node_id, kind, tool, tool_use_id, detail)
SELECT $1::bigint, $2::bigint, 'tool_use', 'bash', 'bulk'||g, 'bulk '||g FROM generate_series(1,700) g`, x.exp, x.i1)
	rexec(t, d, `INSERT INTO activity(exploration_id, node_id, kind, detail) VALUES ($1,$2,'text',repeat('x',200000))`, x.exp, x.ix)

	d.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s, err := d.BeginReportSnapshot(ctx, x.task, 25*time.Second)
	if err != nil {
		t.Fatalf("begin on a single connection: %v", err)
	}
	defer s.Close()

	if _, err := s.SecretSources("", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.ForEachHarvestRow(func(db.ReportHarvestRow) error { return nil }); err != nil {
		t.Fatal(err)
	}
	g, err := s.Graph()
	if err != nil {
		t.Fatal(err)
	}
	findings, err := s.Findings()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Retests(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RetestSummaries(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Credentials(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssetCountsByType(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ActivityNodeStats(); err != nil {
		t.Fatal(err)
	}
	if _, err := report.Resolve(findings, g.DBNodes(), g.DBEdges(), nil); err != nil {
		t.Fatal(err)
	}
	narrow, err := s.NarrowActivity(ids(x.i1, x.i2, x.iDel))
	if err != nil {
		t.Fatal(err)
	}
	if len(narrow) != 11+700 {
		t.Fatalf("narrow rows: %d", len(narrow))
	}
	if err := s.ForEachNodePayload(func(int64, string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		mode string
		in   []int64
		want int
	}{
		{db.ReportActivityLinked, ids(x.i1, x.i2, x.iDel), 11 + 700},
		{db.ReportActivityFull, nil, 11 + 700 + 2 + 1},
	} {
		var n int
		var last int64
		var big bool
		if err := s.ForEachActivity(c.mode, c.in, func(a db.Activity) error {
			if a.ID <= last {
				t.Fatalf("%s: ids are not ascending at %d", c.mode, a.ID)
			}
			last = a.ID
			big = big || len(a.Detail) == 200000
			n++
			return nil
		}); err != nil {
			t.Fatalf("%s: %v", c.mode, err)
		}
		if n != c.want {
			t.Fatalf("%s: got %d rows, want %d", c.mode, n, c.want)
		}
		if c.mode == db.ReportActivityFull && !big {
			t.Fatal("the large payload was not delivered intact")
		}
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

func TestReportSnapshotRefusesUseWhileAResultSetIsOpen(t *testing.T) {
	d, _ := newReportDB(t, "rptbusy")
	x := buildLineageFx(t, d)
	s := beginReport(t, d, x.task)
	if _, err := s.Graph(); err != nil {
		t.Fatal(err)
	}
	var nested []error
	err := s.ForEachActivity(db.ReportActivityFull, nil, func(db.Activity) error {
		_, e1 := s.Findings()
		e2 := s.ForEachActivity(db.ReportActivityFull, nil, func(db.Activity) error { return nil })
		_, _, e3 := s.SessionTimeouts()
		nested = append(nested, e1, e2, e3)
		return errors.New("stop")
	})
	if err == nil || err.Error() != "stop" {
		t.Fatalf("the callback error must be returned unchanged: %v", err)
	}
	for i, e := range nested {
		if !errors.Is(e, db.ErrReportBusy) {
			t.Fatalf("nested call %d: got %v, want ErrReportBusy", i, e)
		}
	}
	// The snapshot is usable again after the stopped iteration.
	if _, _, err := s.SessionTimeouts(); err != nil {
		t.Fatalf("after a stopped iteration: %v", err)
	}
}

func TestReportSnapshotEnforcesTheReadOrder(t *testing.T) {
	d, _ := newReportDB(t, "rptorder")
	x := buildLineageFx(t, d)
	s := beginReport(t, d, x.task)
	if _, err := s.Graph(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SecretSources("", ""); !errors.Is(err, db.ErrReportOrder) {
		t.Fatalf("secrets after the graph: %v", err)
	}
	if err := s.ForEachHarvestRow(func(db.ReportHarvestRow) error { return nil }); !errors.Is(err, db.ErrReportOrder) {
		t.Fatalf("harvest after the graph: %v", err)
	}
	if _, err := s.Findings(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Graph(); !errors.Is(err, db.ErrReportOrder) {
		t.Fatalf("graph after the aggregates: %v", err)
	}
	if err := s.ForEachNodePayload(func(int64, string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.NarrowActivity(ids(x.i1)); !errors.Is(err, db.ErrReportOrder) {
		t.Fatalf("aggregates after the wide streams: %v", err)
	}
	if err := s.ForEachActivity(db.ReportActivityFull, nil, func(db.Activity) error { return nil }); err != nil {
		t.Fatalf("activity after the node payloads: %v", err)
	}
}

func TestReportSnapshotCloseEndsTheTransaction(t *testing.T) {
	d, _ := newReportDB(t, "rptclose")
	x := buildLineageFx(t, d)
	d.SetMaxOpenConns(1)
	s, err := d.BeginReportSnapshot(context.Background(), x.task, reportDeadline)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if _, err := s.Findings(); !errors.Is(err, db.ErrReportClosed) {
		t.Fatalf("use after close: %v", err)
	}
	// The only connection is back in the pool: a plain query works.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var one int
	if err := d.QueryRowContext(ctx, `SELECT 1`).Scan(&one); err != nil || one != 1 {
		t.Fatalf("the connection was not released: %v", err)
	}
}

func TestReportSnapshotDoesNotSeeLaterCommits(t *testing.T) {
	d, _ := newReportDB(t, "rptsnap")
	x := buildLineageFx(t, d)
	s := beginReport(t, d, x.task)
	before, err := s.Findings()
	if err != nil {
		t.Fatal(err)
	}
	addFinding(t, d, x.task, 0, "low", "added after the snapshot began")
	rexec(t, d, `UPDATE tasks SET deleted_at=now() WHERE id=$1`, x.task)
	after, err := s.Findings()
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("the snapshot sees a later commit: %d -> %d findings", len(before), len(after))
	}
}

func TestReportSnapshotStopsWhenTheContextIsCancelled(t *testing.T) {
	d, _ := newReportDB(t, "rptcancel")
	x := buildLineageFx(t, d)
	ctx, cancel := context.WithCancel(context.Background())
	s, err := d.BeginReportSnapshot(ctx, x.task, reportDeadline)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cancel()
	if _, err := s.Graph(); !errors.Is(err, context.Canceled) {
		t.Fatalf("after cancel: got %v, want context.Canceled", err)
	}
}

func TestReportSnapshotRejectsANonPositiveDeadline(t *testing.T) {
	d, _ := newReportDB(t, "rptdl")
	task, _ := newReportTask(t, d, "A")
	if s, err := d.BeginReportSnapshot(context.Background(), task, 0); err == nil {
		s.Close()
		t.Fatal("a zero deadline must be rejected")
	}
}

// The snapshot sets its own timeouts, whatever the role or database defaults are.
// The test records the defaults the application role gets here.
func TestReportSnapshotSetsItsOwnTimeouts(t *testing.T) {
	d, tmp := newReportDB(t, "rpttmo")
	task, _ := newReportTask(t, d, "A")
	admin := tmp.Conn(t)
	ident := pgx.Identifier{tmp.Name}.Sanitize()
	var plainStmt, plainIdle string
	if err := admin.QueryRow(`SELECT current_setting('statement_timeout'), current_setting('idle_in_transaction_session_timeout')`).Scan(&plainStmt, &plainIdle); err != nil {
		t.Fatal(err)
	}
	t.Logf("server defaults before the test sets any: statement_timeout=%s idle_in_transaction_session_timeout=%s", plainStmt, plainIdle)
	if _, err := admin.Exec(`ALTER DATABASE ` + ident + ` SET statement_timeout='7s'`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(`ALTER DATABASE ` + ident + ` SET idle_in_transaction_session_timeout='9s'`); err != nil {
		t.Fatal(err)
	}
	// A fresh pool: its connections start after the ALTER.
	app := &db.DB{DB: tmp.Conn(t)}
	showMS := func(q interface {
		QueryRow(string, ...any) *sql.Row
	}, name string) time.Duration {
		t.Helper()
		var ms int64
		if err := q.QueryRow(`SELECT setting::bigint FROM pg_settings WHERE name=$1`, name).Scan(&ms); err != nil {
			t.Fatal(err)
		}
		return time.Duration(ms) * time.Millisecond
	}
	defStmt, defIdle := showMS(app, "statement_timeout"), showMS(app, "idle_in_transaction_session_timeout")
	t.Logf("effective defaults of the application role: statement_timeout=%v idle_in_transaction_session_timeout=%v", defStmt, defIdle)
	var roleCfg, dbCfg sql.NullString
	if err := app.QueryRow(`SELECT (SELECT array_to_string(rolconfig,',') FROM pg_roles WHERE rolname=current_user)`).Scan(&roleCfg); err != nil {
		t.Fatal(err)
	}
	if err := app.QueryRow(`SELECT (SELECT array_to_string(setconfig,',') FROM pg_db_role_setting WHERE setdatabase=(SELECT oid FROM pg_database WHERE datname=current_database()) AND setrole=0)`).Scan(&dbCfg); err != nil {
		t.Fatal(err)
	}
	t.Logf("role settings: %q database settings: %q", roleCfg.String, dbCfg.String)
	if defStmt != 7*time.Second || defIdle != 9*time.Second {
		t.Fatalf("test premise: the database defaults were not applied (%v, %v)", defStmt, defIdle)
	}

	s, err := app.BeginReportSnapshot(context.Background(), task, 90*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	stmt, idle, err := s.SessionTimeouts()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("effective values inside the snapshot: statement_timeout=%v idle_in_transaction_session_timeout=%v", stmt, idle)
	if stmt != 90*time.Second || idle != 60*time.Second {
		t.Fatalf("snapshot timeouts: statement=%v idle=%v", stmt, idle)
	}
	iso, readOnly, err := s.TransactionMode()
	if err != nil {
		t.Fatal(err)
	}
	if iso != "repeatable read" || !readOnly {
		t.Fatalf("transaction mode: isolation=%q read_only=%v", iso, readOnly)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// SET LOCAL ends with the transaction: the pooled connection has its defaults back.
	if got := showMS(app, "statement_timeout"); got != 7*time.Second {
		t.Fatalf("the statement timeout leaked out of the snapshot: %v", got)
	}
	if got := showMS(app, "idle_in_transaction_session_timeout"); got != 9*time.Second {
		t.Fatalf("the idle timeout leaked out of the snapshot: %v", got)
	}
}

func TestReportSnapshotSecretSourcesReadsProfileProxies(t *testing.T) {
	d, _ := newReportDB(t, "rptproxy")
	f := buildSecretsFixture(t, d)
	rexec(t, d, `UPDATE llm_profiles SET proxy='http://pu:proxy-pass-EEEE@192.0.2.9:3128' WHERE name='p1'`)
	rexec(t, d, `UPDATE llm_profiles SET proxy='http://192.0.2.10:3128' WHERE name='p2'`)
	rexec(t, d, `UPDATE llm_profiles SET proxy='' WHERE name='p3'`)
	s := beginReport(t, d, f.a)

	src, err := s.SecretSources("", "")
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(src.LLMProxies)
	if fmt.Sprint(src.LLMProxies) != "[http://192.0.2.10:3128 http://pu:proxy-pass-EEEE@192.0.2.9:3128]" {
		t.Fatalf("llm proxies: %v", src.LLMProxies)
	}
}

func TestReportSnapshotGraphRejectsEdgeToAnotherExploration(t *testing.T) {
	d, _ := newReportDB(t, "rptedge")
	taskA, expA := newReportTask(t, d, "edge-a")
	_, expB := newReportTask(t, d, "edge-b")
	nodeA := addNode(t, d.Exploration(expA), "goal", "open", "goal a")
	nodeB := addNode(t, d.Exploration(expB), "goal", "open", "goal b")
	rexec(t, d, `INSERT INTO exploration_edges(exploration_id, src_id, dst_id, rel) VALUES ($1,$2,$3,'spawns')`, expA, nodeA, nodeB)
	s := beginReport(t, d, taskA)

	_, err := s.Graph()
	if !errors.Is(err, db.ErrReportEdgeOutsideExploration) {
		t.Fatalf("Graph: got %v, want ErrReportEdgeOutsideExploration", err)
	}
}
