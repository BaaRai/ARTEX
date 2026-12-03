package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/db/dbtest"
)

// These tests run the task report export against a throwaway database through the real HTTP
// handler. All data is synthetic.

// exportEnv is a server on its own temporary database.
type exportEnv struct {
	t     *testing.T
	m     *Manager
	pg    *db.DB
	s     *Server
	token string
}

func newExportEnv(t *testing.T, label string, opts ...Option) *exportEnv {
	t.Helper()
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), label)
	m, err := NewManager(t.TempDir(), "", tmp.DSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir(), opts...)
	s.archiveWG.Wait()
	<-s.side.done
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return &exportEnv{t: t, m: m, pg: m.pg, s: s, token: token}
}

// restoreExportSeams puts the package-level test seams back when the test ends.
func restoreExportSeams(t *testing.T) {
	t.Helper()
	maxBytes, deadline, chunk := reportExportMaxBytes, reportExportDeadline, reportSortChunkBytes
	hook, observer := reportExportHook, reportExportObserver
	t.Cleanup(func() {
		reportExportMaxBytes, reportExportDeadline, reportSortChunkBytes = maxBytes, deadline, chunk
		reportExportHook, reportExportObserver = hook, observer
	})
}

func (e *exportEnv) exec(query string, args ...any) {
	e.t.Helper()
	if _, err := e.pg.Exec(query, args...); err != nil {
		e.t.Fatalf("exec failed (%s): %v", strings.Fields(query)[0], err)
	}
}

func (e *exportEnv) id(query string, args ...any) int64 {
	e.t.Helper()
	var id int64
	if err := e.pg.QueryRow(query, args...).Scan(&id); err != nil {
		e.t.Fatalf("query failed (%s): %v", strings.Fields(query)[0], err)
	}
	return id
}

// do sends a request with the fixture bearer token unless mod removes it.
func (e *exportEnv) do(method, path, body string, mod ...func(*http.Request)) *httptest.ResponseRecorder {
	e.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "192.0.2.7:4242"
	r.Header.Set("Authorization", "Bearer "+e.token)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for _, f := range mod {
		f(r)
	}
	w := httptest.NewRecorder()
	e.s.Handler().ServeHTTP(w, r)
	return w
}

func exportPath(taskID int64, query string) string {
	p := fmt.Sprintf("/api/tasks/%d/report/export", taskID)
	if query != "" {
		p += "?" + query
	}
	return p
}

func (e *exportEnv) export(taskID int64, query string, mod ...func(*http.Request)) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do("GET", exportPath(taskID, query), "", mod...)
}

// stagingRoot is the private staging directory of the export.
func (e *exportEnv) stagingRoot() string { return filepath.Join(e.m.dir, "export-staging") }

// assertNoStaging fails when a staging directory is left behind.
func (e *exportEnv) assertNoStaging() {
	e.t.Helper()
	entries, err := os.ReadDir(e.stagingRoot())
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		e.t.Fatal(err)
	}
	if len(entries) != 0 {
		e.t.Fatalf("staging directory not removed: %d entries left", len(entries))
	}
}

// assertNoOpenTransaction fails when a database connection is still in use.
func (e *exportEnv) assertNoOpenTransaction() {
	e.t.Helper()
	// database/sql releases the connection of a transaction or a result set whose
	// request context ended from a goroutine of its own, so a request cancelled in
	// the middle of a stream can leave the connection in use for a moment after the
	// handler returned. A leaked transaction never lets go: wait a bounded time for
	// the release, and fail if the connection is still held after it.
	deadline := time.Now().Add(5 * time.Second)
	for e.pg.Stats().InUse != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := e.pg.Stats().InUse; n != 0 {
		e.t.Fatalf("%d database connections still in use after the request", n)
	}
}

// bundle is an unpacked export.
type bundle struct {
	names []string
	files map[string][]byte
}

func unzipBundle(t *testing.T, body []byte) bundle {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatalf("response is not a ZIP: %v", err)
	}
	b := bundle{files: map[string][]byte{}}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatalf("read %s: %v", f.Name, err)
		}
		b.names = append(b.names, f.Name)
		b.files[f.Name] = data
	}
	return b
}

func (e *exportEnv) mustExport(taskID int64, query string) bundle {
	e.t.Helper()
	w := e.export(taskID, query)
	if w.Code != 200 {
		e.t.Fatalf("export %q: status %d: %s", query, w.Code, w.Body.String())
	}
	return unzipBundle(e.t, w.Body.Bytes())
}

// table is a parsed CSV file: the header and the records as column maps.
type table struct {
	header []string
	rows   []map[string]string
}

func parseCSV(t *testing.T, name string, data []byte) table {
	t.Helper()
	if !bytes.HasPrefix(data, []byte("\xEF\xBB\xBF")) {
		t.Fatalf("%s: no BOM", name)
	}
	data = data[3:]
	if bytes.Contains(bytes.ReplaceAll(data, []byte("\r\n"), nil), []byte("\r")) {
		t.Fatalf("%s: a bare CR outside a CRLF record end", name)
	}
	recs, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil {
		t.Fatalf("%s: does not parse: %v", name, err)
	}
	if len(recs) == 0 {
		t.Fatalf("%s: empty", name)
	}
	tb := table{header: recs[0]}
	for _, rec := range recs[1:] {
		row := map[string]string{}
		for i, h := range tb.header {
			row[h] = rec[i]
		}
		tb.rows = append(tb.rows, row)
	}
	return tb
}

func (b bundle) table(t *testing.T, name string) table {
	t.Helper()
	data, ok := b.files[name]
	if !ok {
		t.Fatalf("bundle has no %s (members: %v)", name, b.names)
	}
	return parseCSV(t, name, data)
}

func (tb table) col(name string) []string {
	out := make([]string, len(tb.rows))
	for i, r := range tb.rows {
		out[i] = r[name]
	}
	return out
}

func (tb table) find(col, value string) map[string]string {
	for _, r := range tb.rows {
		if r[col] == value {
			return r
		}
	}
	return nil
}

func idStrs(ids ...int64) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = strconv.FormatInt(id, 10)
	}
	return out
}

func sameList(t *testing.T, what string, got, want []string) {
	t.Helper()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("%s: got %v, want %v", what, got, want)
	}
}

// r1Files are the members of an export with activity=linked or full.
var r1Files = []string{"manifest.json", "task.csv", "findings.csv", "retests.csv", "finding_dependencies.csv",
	"finding_steps.csv", "reproduction.csv", "activity.csv", "graph_nodes.csv", "graph_edges.csv", "credentials.csv"}

// activityDerived are the members that the activity=none export leaves out.
var activityDerived = map[string]bool{"activity.csv": true, "finding_steps.csv": true, "reproduction.csv": true}

type manifestDoc struct {
	SchemaVersion int    `json:"schema_version"`
	Release       string `json:"release"`
	GeneratedAt   string `json:"generated_at"`
	ArtexVersion  string `json:"artex_version"`
	TaskID        int64  `json:"task_id"`
	ExplorationID int64  `json:"exploration_id"`
	Parameters    struct {
		Activity string `json:"activity"`
	} `json:"parameters"`
	Limits         map[string]any `json:"limits"`
	TimeZone       string         `json:"time_zone"`
	FormulaGuard   string         `json:"formula_guard"`
	ListJoiner     string         `json:"list_joiner"`
	Classification string         `json:"classification"`
	Files          map[string]struct {
		Rows   int    `json:"rows"`
		SHA256 string `json:"sha256"`
	} `json:"files"`
	AssetCountsByType             map[string]int `json:"asset_counts_by_type"`
	TruncatedCells                int            `json:"truncated_cells"`
	GuardedCells                  int            `json:"guarded_cells"`
	Sidecars                      int            `json:"sidecars"`
	SidecarsCut                   int            `json:"sidecars_cut"`
	LineageTruncatedFindings      int            `json:"lineage_truncated_findings"`
	FindingsWithoutSteps          int            `json:"findings_without_steps"`
	FindingsWithoutNode           int            `json:"findings_without_node"`
	FindingNodesWithoutFindingRow int            `json:"finding_nodes_without_finding_row"`
	ShortSecretsNotScrubbed       int            `json:"short_secrets_not_scrubbed"`
	UnparseableProxyURLs          int            `json:"unparseable_proxy_urls"`
	OmittedPayloads               map[string]int `json:"omitted_payloads"`
	Notes                         []string       `json:"notes"`
}

func (b bundle) manifest(t *testing.T) manifestDoc {
	t.Helper()
	var m manifestDoc
	if err := json.Unmarshal(b.files["manifest.json"], &m); err != nil {
		t.Fatalf("manifest.json: %v", err)
	}
	return m
}

// ---------------------------------------------------------------- the synthetic fixture

// exportFx is the synthetic task of the export tests. Finding ids ascend in creation order; the
// export orders them by severity rank and then id.
type exportFx struct {
	task, exp                                       int64
	origin, goal, i1, iDel, i2, iFollow, iUnrel     int64
	iMed, iHigh, iBlank, factX, digest              int64
	nCrit, nMed, nHigh, nBlank, nOrphan             int64
	fInfo, fLow, fMed, fHigh, fCrit2, fCrit1        int64
	fBlank, fMed2                                   int64
	a                                               map[string]int64 // activity rows by name
	credAlice, credBob, credCarol                   int64
	retestStopped, retestPending, retestA, retestB  int64
	assetIP1, assetIP2, assetDomain, assetForeignIP int64
}

const (
	fxBase       = "2026-01-01 00:00:00+00"
	fxShortPw    = "short7!"
	fxAlicePw    = "Synthetic-pass-1"
	fxHyperlink  = `=HYPERLINK("http://example.com/x","y")`
	fxMidCell    = "Result; =1+1 after semicolon"
	fxQuotedName = `=1+1 "quoted"; @cmd`
)

func (e *exportEnv) addNode(es *db.ExplorationStore, kind, state, summary string) int64 {
	e.t.Helper()
	id, err := es.AddNode(kind, map[string]any{"summary": summary}, 1, state, "planner", nil)
	if err != nil {
		e.t.Fatalf("add %s node: %v", kind, err)
	}
	return id
}

func (e *exportEnv) link(es *db.ExplorationStore, from int64, rel string, to int64) {
	e.t.Helper()
	if err := es.Link(from, rel, to); err != nil {
		e.t.Fatalf("link %d -%s-> %d: %v", from, rel, to, err)
	}
}

func (e *exportEnv) addFinding(task, node int64, severity, name string) int64 {
	e.t.Helper()
	id, err := e.pg.AddFinding(task, node, "synthetic-class", name, severity, "summary of "+name, "evidence of "+name, "worker-1", nil)
	if err != nil {
		e.t.Fatalf("add finding: %v", err)
	}
	return id
}

// act records one activity row through the engine's recorder path.
func (e *exportEnv) act(task *Task, node int64, worker, kind, tool, toolUseID, detail string, isErr bool) int64 {
	e.t.Helper()
	summary := detail
	if before, _, found := strings.Cut(summary, "\n"); found {
		summary = before
	}
	if kind == "tool_use" {
		summary = tool + " " + summary
	}
	a := db.Activity{Worker: worker, Kind: kind, Tool: tool, ToolUseID: toolUseID, Summary: summary, Detail: detail, IsError: isErr}
	if node != 0 {
		a.NodeID = &node
	}
	got := e.s.engine.emitActivity(task, a)
	if got.ID == 0 {
		e.t.Fatalf("activity %s %s was not stored", kind, tool)
	}
	return got.ID
}

func (e *exportEnv) retest(finding int64, status, verdict, notes, started, finished string) int64 {
	e.t.Helper()
	var startedAt, finishedAt any
	if started != "" {
		startedAt = started
	}
	if finished != "" {
		finishedAt = finished
	}
	return e.id(`INSERT INTO finding_retests(finding_id, status, verdict, notes, snapshot, summary, evidence, error, started_at, finished_at)
VALUES ($1,$2,$3,$4,'{"snapshot_marker":"never exported"}','summary '||$4,'evidence '||$4,'',$5::timestamptz,$6::timestamptz) RETURNING id`,
		finding, status, verdict, notes, startedAt, finishedAt)
}

func (e *exportEnv) credential(taskID int64, domain, user, password string) int64 {
	e.t.Helper()
	body, err := json.Marshal(map[string]string{"domain": domain, "username": user, "password": password})
	if err != nil {
		e.t.Fatal(err)
	}
	w := e.do("POST", fmt.Sprintf("/api/tasks/%d/credentials", taskID), string(body))
	if w.Code != 201 {
		e.t.Fatalf("declare credential: %d %s", w.Code, w.Body.String())
	}
	var out struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.ID == 0 {
		e.t.Fatalf("credential response %s: %v", w.Body.String(), err)
	}
	return out.ID
}

// pinTimes gives every exported timestamp a fixed value derived from the row id, so that two
// databases built the same way produce the same bundle. The update triggers are switched off
// for it; the database is a throwaway one.
func (e *exportEnv) pinTimes() {
	e.t.Helper()
	for _, q := range []string{
		`ALTER TABLE tasks DISABLE TRIGGER trg_tasks_upd`,
		`ALTER TABLE exploration_nodes DISABLE TRIGGER trg_expnodes_upd`,
		`UPDATE tasks SET created_at='` + fxBase + `'::timestamptz, updated_at='` + fxBase + `'::timestamptz + interval '1 day', first_run_at='` + fxBase + `'::timestamptz + interval '1 hour', completed_at=NULL, deadline_at=NULL`,
		`UPDATE exploration_nodes SET created_at='` + fxBase + `'::timestamptz + id * interval '1 minute', updated_at='` + fxBase + `'::timestamptz + id * interval '2 minutes', completed_at=CASE WHEN state='done' THEN '` + fxBase + `'::timestamptz + id * interval '3 minutes' ELSE NULL END`,
		`UPDATE exploration_edges SET created_at='` + fxBase + `'::timestamptz + interval '30 minutes'`,
		`UPDATE activity SET created_at='` + fxBase + `'::timestamptz + id * interval '1 second'`,
		`UPDATE findings SET created_at='` + fxBase + `'::timestamptz + interval '1 hour' + id * interval '1 minute'`,
		`UPDATE finding_retests SET created_at='` + fxBase + `'::timestamptz + interval '2 hours' + id * interval '1 minute'`,
		`UPDATE task_credentials SET created_at='` + fxBase + `'::timestamptz + id * interval '1 hour', updated_at='` + fxBase + `'::timestamptz + id * interval '2 hours'`,
	} {
		e.exec(q)
	}
}

// buildExportFixture creates the synthetic task: every severity rank (including a mixed-case value,
// an unknown one and a blank one), ties in a rank, findings with and without a node, retests
// and steps, a shared ancestor, a soft-deleted intent, a digest, a follow-up intent, an orphan
// finding node, activity of every shape and three credentials.
func (e *exportEnv) buildExportFixture() *exportFx {
	e.t.Helper()
	x := &exportFx{a: map[string]int64{}}
	task, err := e.m.CreateTaskWithOptions("Synthetic description of the task", "Synthetic goal of the task", db.TaskCreateOptions{Name: "Synthetic task"})
	if err != nil {
		e.t.Fatal(err)
	}
	x.task, _ = strconv.ParseInt(task.ID, 10, 64)
	x.exp = task.ExpID
	es := e.pg.Exploration(x.exp)
	if x.origin, err = es.OriginFactID(); err != nil || x.origin == 0 {
		e.t.Fatalf("origin fact: %d %v", x.origin, err)
	}
	x.goal = e.addNode(es, "goal", "open", "Synthetic goal node")
	x.i1 = e.addNode(es, "intent", "done", "Synthetic intent one")
	x.iDel = e.addNode(es, "intent", "done", "Synthetic intent deleted")
	x.i2 = e.addNode(es, "intent", "done", "Synthetic intent two")
	x.iFollow = e.addNode(es, "intent", "open", "Synthetic follow-up intent")
	x.iUnrel = e.addNode(es, "intent", "done", "Synthetic unrelated intent")
	x.iMed = e.addNode(es, "intent", "done", "Synthetic intent for the medium finding")
	x.iHigh = e.addNode(es, "intent", "done", "Synthetic intent for the high finding")
	x.iBlank = e.addNode(es, "intent", "done", "Synthetic intent for the blank finding")
	x.factX = e.addNode(es, "fact", "confirmed", "Synthetic fact X")
	x.nCrit = e.addNode(es, "finding", "confirmed", "Synthetic finding node critical")
	x.nMed = e.addNode(es, "finding", "confirmed", "Synthetic finding node medium")
	x.nHigh = e.addNode(es, "finding", "confirmed", "Synthetic finding node high")
	x.nBlank = e.addNode(es, "finding", "confirmed", "Synthetic finding node blank")
	x.nOrphan = e.addNode(es, "finding", "confirmed", "Synthetic finding node without a row")
	x.digest = e.addNode(es, "digest", "active", "Synthetic digest")
	e.exec(`UPDATE exploration_nodes SET state='deleted', delete_reason='superseded' WHERE id=$1`, x.iDel)

	e.link(es, x.origin, "derived_from", x.i1)
	e.link(es, x.i1, "yields", x.factX)
	e.link(es, x.iDel, "yields", x.factX)
	e.link(es, x.factX, "derived_from", x.i2)
	e.link(es, x.i2, "yields", x.nCrit)
	e.link(es, x.nCrit, "proves", x.goal)
	e.link(es, x.nCrit, "derived_from", x.iFollow)
	e.link(es, x.digest, "covers", x.factX)
	e.link(es, x.origin, "spawns", x.goal)
	e.link(es, x.factX, "derived_from", x.iHigh)
	e.link(es, x.iHigh, "yields", x.nHigh)
	e.link(es, x.iMed, "yields", x.nMed)
	e.link(es, x.iBlank, "yields", x.nBlank)

	x.fInfo = e.addFinding(x.task, 0, "Informational", "Synthetic finding info")
	x.fLow = e.addFinding(x.task, 0, "LOW", "Synthetic finding low")
	x.fMed = e.addFinding(x.task, x.nMed, "medium", "Synthetic finding medium")
	x.fHigh = e.addFinding(x.task, x.nHigh, "High", "Synthetic finding high")
	x.fCrit2 = e.addFinding(x.task, 0, "critical", "Synthetic finding critical two")
	x.fCrit1 = e.addFinding(x.task, x.nCrit, "critical", fxQuotedName)
	x.fBlank = e.addFinding(x.task, x.nBlank, "", "")
	x.fMed2 = e.addFinding(x.task, 0, "Medium", "Synthetic finding medium two")
	e.exec(`UPDATE findings SET status='fixed', ticket_id='TCK-1', asset_ids='[]', report='Report of the critical finding', evidence_version=3, report_evidence_version=2 WHERE id=$1`, x.fCrit1)

	use := func(node int64, name, tool, tuid, detail string) {
		x.a[name] = e.act(task, node, "work#1", "tool_use", tool, tuid, detail, false)
	}
	res := func(node int64, name, tool, tuid, detail string, isErr bool) {
		x.a[name] = e.act(task, node, "work#1", "tool_result", tool, tuid, detail, isErr)
	}
	use(x.i1, "i1Use", "bash", "a1", "echo i1")
	res(x.i1, "i1Res", "bash", "a1", "i1", false)
	use(x.iDel, "delUse", "bash", "d1", "echo del")
	res(x.iDel, "delRes", "bash", "d1", "del", false)
	use(x.i2, "i2Use1", "bash", "t1", "curl -u alice:"+fxAlicePw+" http://192.0.2.10/")
	res(x.i2, "i2Res1", "bash", "t1", "ok", false)
	// a row whose nullable columns are all NULL
	if _, err := e.pg.Exec(`INSERT INTO activity(exploration_id, node_id) VALUES ($1,$2)`, x.exp, x.i2); err != nil {
		e.t.Fatal(err)
	}
	x.a["i2Null"] = e.id(`SELECT max(id) FROM activity WHERE exploration_id=$1`, x.exp)
	x.a["i2Think"] = e.act(task, x.i2, "work#1", "thinking", "", "", "reasoning text", false)
	use(x.i2, "i2Report", "report_finding", "t2", `{"name":"Synthetic finding"}`)
	res(x.i2, "i2ReportRes", "report_finding", "t2", "recorded", false)
	x.a["i2Usage"] = e.act(task, x.i2, "work#1", "usage", "", "", "", false)
	x.a["i2Text"] = e.act(task, x.i2, "work#1", "text", "", "", "closing words", false)
	use(x.i2, "i2Use3", "bash", "t3", "echo after")
	use(x.iMed, "medUse", "bash", "m1", fxHyperlink)
	res(x.iMed, "medRes", "bash", "m1", fxMidCell, true)
	use(x.iUnrel, "unrelUse", "bash", "u1", "echo unrelated")
	x.a["plan"] = e.act(task, 0, "planner", "text", "", "", "planner words", false)
	use(x.iFollow, "followUse", "bash", "f1", "echo follow-up")

	x.retestStopped = e.retest(x.fLow, "stopped", "", "r-stopped", "2026-03-01 10:00:00+00", "")
	x.retestPending = e.retest(x.fHigh, "pending", "", "r-pending", "", "")
	x.retestA = e.retest(x.fCrit1, "completed", "reproduced", "r-a", "2026-03-01 10:00:00+00", "2026-03-01 10:05:00+00")
	x.retestB = e.retest(x.fCrit1, "failed", "", "r-b", "2026-03-02 10:00:00+00", "2026-03-02 10:01:00+00")

	x.credAlice = e.credential(x.task, "api.example.com", "alice", fxAlicePw)
	x.credBob = e.credential(x.task, "api.example.com", "bob", "")
	x.credCarol = e.credential(x.task, "api.example.com", "carol", fxShortPw)

	// assets: two of this task (one per source), one in both sources, one of another task
	other, err := e.m.CreateTaskWithOptions("Synthetic other task", "Synthetic other goal", db.TaskCreateOptions{Name: "Synthetic other"})
	if err != nil {
		e.t.Fatal(err)
	}
	otherID, _ := strconv.ParseInt(other.ID, 10, 64)
	x.assetIP1 = e.id(`INSERT INTO assets(type, ip) VALUES ('ip','192.0.2.50') RETURNING id`)
	x.assetIP2 = e.id(`INSERT INTO assets(type, ip, task_ids) VALUES ('ip','192.0.2.51', ARRAY[$1::bigint]) RETURNING id`, x.task)
	x.assetDomain = e.id(`INSERT INTO assets(type, domain, task_ids) VALUES ('root_domain','example.com', ARRAY[$1::bigint]) RETURNING id`, x.task)
	x.assetForeignIP = e.id(`INSERT INTO assets(type, ip, task_ids) VALUES ('ip','192.0.2.52', ARRAY[$1::bigint]) RETURNING id`, otherID)
	e.exec(`INSERT INTO task_asset_links(task_id, asset_id) VALUES ($1,$2),($1,$3) ON CONFLICT DO NOTHING`, x.task, x.assetIP1, x.assetDomain)
	e.pinTimes()
	return x
}
