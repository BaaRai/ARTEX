package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/mkilijanek/artex/db"
)

// wantHeaders is the column contract of the files of the first release.
var wantHeaders = map[string]string{
	"task.csv": "id,name,category_id,status,company_id,parent_ref,created_at,first_run_at,deadline_at,completed_at,updated_at," +
		"timeout_seconds,exploration_id,exploration_status,round_no,description,description_truncated,description_bytes,description_guarded," +
		"goal,goal_truncated,goal_bytes,goal_guarded,source_task_ids",
	"findings.csv": "id,task_id,node_id,severity,status,worker,created_at,evidence_version,report_evidence_version,vulnclass,name,ticket_id,title," +
		"report_stale,asset_ids,asset_count,traffic_binding_count,summary,evidence,evidence_truncated,evidence_bytes,evidence_guarded," +
		"report,report_truncated,report_bytes,report_guarded,dependency_status,producing_intent_ids,lineage_node_count,lineage_intent_count," +
		"lineage_truncated,step_count,finding_anchor_activity_id,anchor_method,followup_intent_ids,proved_goal_node_ids,retest_count," +
		"last_retest_id,last_retest_status,last_retest_verdict,last_retest_created_at,last_retest_started_at,last_retest_finished_at," +
		"last_completed_retest_id,last_completed_retest_verdict,last_completed_retest_finished_at",
	"retests.csv": "id,finding_id,conversation_id,status,verdict,created_at,started_at,finished_at,duration_ms,notes,error," +
		"summary,summary_truncated,summary_bytes,summary_guarded,evidence,evidence_truncated,evidence_bytes,evidence_guarded",
	"finding_dependencies.csv": "finding_id,node_id,depth,role,via_rel,from_node_id,node_kind,node_state",
	"finding_steps.csv": "finding_id,seq,intent_node_id,depth,role,activity_id,created_at,worker,kind,tool,tool_use_id,paired_activity_id," +
		"is_error,phase,command,command_truncated,command_bytes,command_guarded",
	"reproduction.csv": "finding_id,severity,status,title,last_retest_verdict,last_retest_finished_at,seq,phase,intent_node_id,intent_summary," +
		"depth,activity_id,created_at,tool,is_error,command,command_truncated,command_bytes,command_guarded," +
		"result_activity_id,result_is_error,result_excerpt",
	"activity.csv": "id,created_at,node_id,node_kind,worker,main_seg,kind,tool,tool_use_id,is_error,summary,detail,detail_truncated," +
		"detail_bytes,detail_guarded,metadata,input_tokens,output_tokens,cache_read_tokens,cache_write_tokens",
	"graph_nodes.csv": "id,kind,state,priority,origin,owner,blocked_reason,delete_reason,created_at,updated_at,completed_at,summary," +
		"payload,payload_truncated,payload_bytes,payload_guarded,asset_ids,finding_id,activity_rows,first_activity_id,last_activity_id",
	"graph_edges.csv": "src_id,rel,dst_id,created_at",
	"credentials.csv": "id,domain,username,source,note,created_at,updated_at,password_present,password_len,scrubbed",
}

func TestReportExportBundleMatchesTheManifest(t *testing.T) {
	e := newExportEnv(t, "rx_bundle")
	x := e.buildExportFixture()
	w := e.export(x.task, "")
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	h := w.Header()
	if h.Get("Content-Type") != "application/zip" || h.Get("Cache-Control") != "no-store" || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("headers: %v", h)
	}
	// The file name is made of constants and integers only.
	if !regexp.MustCompile(fmt.Sprintf(`^attachment; filename="artex-task-%d-report-\d{8}-\d{6}Z\.zip"$`, x.task)).MatchString(h.Get("Content-Disposition")) {
		t.Fatalf("Content-Disposition: %q", h.Get("Content-Disposition"))
	}
	b := unzipBundle(t, w.Body.Bytes())
	sameList(t, "members", b.names, r1Files)
	for name, want := range wantHeaders {
		got := strings.Join(b.table(t, name).header, ",")
		if got != want {
			t.Errorf("%s header:\n got  %s\n want %s", name, got, want)
		}
	}

	m := b.manifest(t)
	if m.SchemaVersion != 1 || m.Release != "r1" || m.TaskID != x.task || m.ExplorationID != x.exp || m.Parameters.Activity != "linked" ||
		m.TimeZone != "UTC" || m.ListJoiner != "|" || m.FormulaGuard != "apostrophe-prefix, also after ';'" || m.Classification == "" || m.ArtexVersion == "" {
		t.Fatalf("manifest header fields: %+v", m)
	}
	if _, err := time.Parse(time.RFC3339, m.GeneratedAt); err != nil {
		t.Fatalf("generated_at %q: %v", m.GeneratedAt, err)
	}
	if len(m.Files) != len(r1Files)-1 {
		t.Fatalf("manifest lists %d files, want %d", len(m.Files), len(r1Files)-1)
	}
	for _, name := range r1Files[1:] {
		entry, ok := m.Files[name]
		if !ok {
			t.Fatalf("manifest has no entry for %s", name)
		}
		sum := sha256.Sum256(b.files[name])
		if entry.SHA256 != hex.EncodeToString(sum[:]) {
			t.Errorf("%s: sha256 differs from the member", name)
		}
		if rows := len(b.table(t, name).rows); entry.Rows != rows {
			t.Errorf("%s: manifest says %d rows, the file has %d", name, entry.Rows, rows)
		}
	}
	if m.Files["findings.csv"].Rows != 8 || m.Files["task.csv"].Rows != 1 || m.Files["credentials.csv"].Rows != 3 || m.Files["retests.csv"].Rows != 4 {
		t.Errorf("row counts: %+v", m.Files)
	}
	// reconciliation counters (AC21)
	if m.FindingsWithoutSteps != 5 || m.FindingsWithoutNode != 4 || m.FindingNodesWithoutFindingRow != 1 || m.LineageTruncatedFindings != 0 {
		t.Errorf("reconciliation: without_steps=%d without_node=%d nodes_without_row=%d lineage_truncated=%d",
			m.FindingsWithoutSteps, m.FindingsWithoutNode, m.FindingNodesWithoutFindingRow, m.LineageTruncatedFindings)
	}
	if m.ShortSecretsNotScrubbed != 1 || m.TruncatedCells != 0 || m.GuardedCells < 3 || m.Sidecars != 0 || m.SidecarsCut != 0 {
		t.Errorf("counters: short=%d truncated=%d guarded=%d sidecars=%d/%d", m.ShortSecretsNotScrubbed, m.TruncatedCells, m.GuardedCells, m.Sidecars, m.SidecarsCut)
	}
	if len(m.AssetCountsByType) != 2 || m.AssetCountsByType["ip"] != 2 || m.AssetCountsByType["root_domain"] != 1 {
		t.Errorf("asset_counts_by_type: %v", m.AssetCountsByType)
	}
	if m.OmittedPayloads == nil {
		t.Error("omitted_payloads is missing")
	}
	notes := strings.Join(m.Notes, "\n")
	for _, want := range []string{"declared provenance", "incomplete", "no tool ever saw", "insert_assets", "list_assets", "inherited"} {
		if !strings.Contains(notes, want) {
			t.Errorf("the notes do not mention %q", want)
		}
	}
}

func TestReportExportActivityParameter(t *testing.T) {
	e := newExportEnv(t, "rx_param")
	x := e.buildExportFixture()

	linked := e.mustExport(x.task, "activity=linked")
	def := e.mustExport(x.task, "")
	full := e.mustExport(x.task, "activity=full")
	none := e.mustExport(x.task, "activity=none")

	// linked: every row of every lineage intent except thinking and usage; rows with a NULL kind stay.
	a := x.a
	wantLinked := idStrs(a["i1Use"], a["i1Res"], a["delUse"], a["delRes"], a["i2Use1"], a["i2Res1"], a["i2Null"], a["i2Report"], a["i2ReportRes"],
		a["i2Text"], a["i2Use3"], a["medUse"], a["medRes"])
	sameList(t, "linked activity ids", linked.table(t, "activity.csv").col("id"), wantLinked)
	sameList(t, "default activity ids", def.table(t, "activity.csv").col("id"), wantLinked)
	// full: every row that has a node (the follow-up and unrelated intents too); no planner row.
	wantFull := idStrs(a["i1Use"], a["i1Res"], a["delUse"], a["delRes"], a["i2Use1"], a["i2Res1"], a["i2Null"], a["i2Report"], a["i2ReportRes"],
		a["i2Text"], a["i2Use3"], a["medUse"], a["medRes"], a["unrelUse"], a["followUse"])
	sameList(t, "full activity ids", full.table(t, "activity.csv").col("id"), wantFull)
	for _, row := range full.table(t, "activity.csv").rows {
		if row["kind"] == "thinking" || row["kind"] == "usage" || row["node_id"] == "" {
			t.Fatalf("activity.csv has a row that must not be exported: %v", row)
		}
	}
	// the row with every nullable column NULL is exported with empty cells
	nullRow := linked.table(t, "activity.csv").find("id", fmt.Sprint(a["i2Null"]))
	if nullRow == nil || nullRow["kind"] != "" || nullRow["tool"] != "" || nullRow["worker"] != "" || nullRow["tool_use_id"] != "" || nullRow["detail"] != "" || nullRow["summary"] != "" {
		t.Fatalf("NULL row: %v", nullRow)
	}
	// step files are the same in linked and full: they only depend on the lineage
	for _, name := range []string{"finding_steps.csv", "reproduction.csv"} {
		if !bytes.Equal(linked.files[name], full.files[name]) {
			t.Errorf("%s differs between linked and full", name)
		}
	}
	// none: the activity-derived files are left out; everything else is byte-identical
	for _, name := range r1Files {
		if activityDerived[name] {
			if _, ok := none.files[name]; ok {
				t.Errorf("activity=none still has %s", name)
			}
			continue
		}
		if name == "manifest.json" {
			continue
		}
		if !bytes.Equal(none.files[name], linked.files[name]) {
			t.Errorf("%s differs between none and linked", name)
		}
	}
	nm := none.manifest(t)
	if nm.Parameters.Activity != "none" || len(nm.Files) != len(r1Files)-1-len(activityDerived) {
		t.Errorf("none manifest: activity=%q files=%d", nm.Parameters.Activity, len(nm.Files))
	}
	if full.manifest(t).Parameters.Activity != "full" {
		t.Error("full manifest does not say full")
	}

	for _, q := range []string{"activity=bogus", "activity=", "activity=linked&activity=full", "activity=FULL", "format=csv", "sessions=1", "reasoning=1", "activity=full&x=1"} {
		w := e.export(x.task, q)
		if w.Code != 400 {
			t.Errorf("query %q: status %d, want 400", q, w.Code)
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("query %q: no no-store on the error", q)
		}
	}
	e.assertNoStaging()
}

func TestReportExportDependenciesEndToEnd(t *testing.T) {
	e := newExportEnv(t, "rx_deps")
	x := e.buildExportFixture()
	b := e.mustExport(x.task, "")

	deps := b.table(t, "finding_dependencies.csv")
	type dep struct{ node, depth, role, via, from, kind, state string }
	byFinding := map[string][]dep{}
	for _, r := range deps.rows {
		byFinding[r["finding_id"]] = append(byFinding[r["finding_id"]], dep{r["node_id"], r["depth"], r["role"], r["via_rel"], r["from_node_id"], r["node_kind"], r["node_state"]})
	}
	id := func(v int64) string { return fmt.Sprint(v) }
	want := []dep{
		{id(x.nCrit), "0", "finding", "", "", "finding", "confirmed"},
		{id(x.i2), "1", "producing_intent", "yields", id(x.nCrit), "intent", "done"},
		{id(x.factX), "2", "ancestor_fact", "derived_from", id(x.i2), "fact", "confirmed"},
		{id(x.i1), "3", "ancestor_intent", "yields", id(x.factX), "intent", "done"},
		{id(x.iDel), "3", "ancestor_intent", "yields", id(x.factX), "intent", "deleted"},
		{id(x.origin), "4", "ancestor_fact", "derived_from", id(x.i1), "fact", "origin"},
	}
	got := byFinding[id(x.fCrit1)]
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("lineage of the critical finding:\n got  %v\n want %v", got, want)
	}
	for _, d := range got {
		if d.node == id(x.digest) || d.node == id(x.iFollow) || d.node == id(x.goal) {
			t.Fatalf("lineage holds a digest, goal or follow-up node: %v", d)
		}
	}
	// the finding that shares the ancestors
	gotHigh := byFinding[id(x.fHigh)]
	if len(gotHigh) != 6 || gotHigh[1].role != "producing_intent" || gotHigh[2].node != id(x.factX) {
		t.Fatalf("lineage of the high finding: %v", gotHigh)
	}
	// findings without a node have no rows
	if len(byFinding[id(x.fInfo)]) != 0 || len(byFinding[id(x.fCrit2)]) != 0 {
		t.Fatal("a finding without a node has dependency rows")
	}
	// (finding_id, depth, node_id) order
	var prev []string
	for _, r := range deps.rows {
		cur := []string{r["finding_id"], r["depth"], r["node_id"]}
		if prev != nil && !tupleLess(prev, cur) {
			t.Fatalf("dependencies are not in (finding_id, depth, node_id) order at %v after %v", cur, prev)
		}
		prev = cur
	}

	f := b.table(t, "findings.csv")
	crit := f.find("id", id(x.fCrit1))
	if crit["followup_intent_ids"] != id(x.iFollow) || crit["proved_goal_node_ids"] != id(x.goal) || crit["producing_intent_ids"] != id(x.i2) {
		t.Fatalf("critical finding columns: %v", crit)
	}
	if crit["dependency_status"] != "ok" || crit["lineage_node_count"] != "6" || crit["lineage_intent_count"] != "3" || crit["lineage_truncated"] != "false" ||
		crit["anchor_method"] != "report_finding_call" || crit["finding_anchor_activity_id"] != id(x.a["i2Report"]) || crit["step_count"] != "9" {
		t.Fatalf("critical finding lineage columns: %v", crit)
	}
	if st := f.find("id", id(x.fBlank))["dependency_status"]; st != "no_steps" {
		t.Fatalf("blank finding status %q, want no_steps", st)
	}
	if st := f.find("id", id(x.fInfo))["dependency_status"]; st != "no_node" {
		t.Fatalf("finding without node status %q, want no_node", st)
	}
	if med := f.find("id", id(x.fMed)); med["anchor_method"] != "timestamp_fallback" || med["finding_anchor_activity_id"] != id(x.a["medRes"]) {
		t.Fatalf("medium finding anchor: %v", med)
	}

	// steps of the critical finding: the tool rows of the intents of its lineage in execution order,
	// the phase by activity id, the command on tool_use rows only.
	steps := b.table(t, "finding_steps.csv")
	var crit1 []map[string]string
	for _, r := range steps.rows {
		if r["finding_id"] == id(x.fCrit1) {
			crit1 = append(crit1, r)
		}
	}
	a := x.a
	order := []string{"i1Use", "i1Res", "delUse", "delRes", "i2Use1", "i2Res1", "i2Report", "i2ReportRes", "i2Use3"}
	var wantIDs []int64
	for _, n := range order {
		wantIDs = append(wantIDs, a[n])
	}
	sameList(t, "critical steps", colOf(crit1, "activity_id"), idStrs(wantIDs...))
	sameList(t, "critical seq", colOf(crit1, "seq"), []string{"1", "2", "3", "4", "5", "6", "7", "8", "9"})
	sameList(t, "critical phases", colOf(crit1, "phase"), []string{"before", "before", "before", "before", "before", "before", "before", "after", "after"})
	sameList(t, "critical intents", colOf(crit1, "intent_node_id"), idStrs(x.i1, x.i1, x.iDel, x.iDel, x.i2, x.i2, x.i2, x.i2, x.i2))
	sameList(t, "critical depths", colOf(crit1, "depth"), []string{"3", "3", "3", "3", "1", "1", "1", "1", "1"})
	sameList(t, "critical roles", colOf(crit1, "role"), []string{"ancestor_intent", "ancestor_intent", "ancestor_intent", "ancestor_intent",
		"producing_intent", "producing_intent", "producing_intent", "producing_intent", "producing_intent"})
	if crit1[0]["command"] != "echo i1" || crit1[1]["command"] != "" || crit1[0]["paired_activity_id"] != id(a["i1Res"]) || crit1[1]["paired_activity_id"] != id(a["i1Use"]) {
		t.Fatalf("command and pairing: %v / %v", crit1[0], crit1[1])
	}
	// the alice password is replaced by the marker of her credential
	if got := crit1[4]["command"]; got != "curl -u alice:[REDACTED:task_credential#"+id(x.credAlice)+"] http://192.0.2.10/" {
		t.Fatalf("scrubbed command: %q", got)
	}
	// steps are in (finding_id, seq) order, so the finding with the lower id comes first
	var seen []string
	for _, r := range steps.rows {
		if len(seen) == 0 || seen[len(seen)-1] != r["finding_id"] {
			seen = append(seen, r["finding_id"])
		}
	}
	sameList(t, "finding order of finding_steps.csv", seen, idStrs(x.fMed, x.fHigh, x.fCrit1))
}

func tupleLess(a, b []string) bool {
	for i := range a {
		if a[i] == b[i] {
			continue
		}
		x, y := 0, 0
		fmt.Sscan(a[i], &x)
		fmt.Sscan(b[i], &y)
		return x < y
	}
	return false
}

func colOf(rows []map[string]string, col string) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r[col]
	}
	return out
}

func TestReportExportFlagsGuardedAndTruncatedCells(t *testing.T) {
	e := newExportEnv(t, "rx_cells")
	x := e.buildExportFixture()
	long := strings.Repeat("a", 40000)
	multi := strings.Repeat("é", 33000) // two bytes each, one UTF-16 unit each
	e.exec(`UPDATE findings SET evidence=$2, report='='||$3 WHERE id=$1`, x.fMed, long, multi)

	b := e.mustExport(x.task, "")
	f := b.table(t, "findings.csv")
	med := f.find("id", fmt.Sprint(x.fMed))
	if med["evidence_truncated"] != "true" || med["evidence_bytes"] != "40000" || len(med["evidence"]) != 32000 || med["evidence_guarded"] != "false" {
		t.Fatalf("long evidence: truncated=%s bytes=%s len=%d guarded=%s", med["evidence_truncated"], med["evidence_bytes"], len(med["evidence"]), med["evidence_guarded"])
	}
	// The cap counts UTF-16 units after the guard prefix: "'" + 31999 runes.
	if r := []rune(med["report"]); med["report_guarded"] != "true" || med["report_truncated"] != "true" || med["report_bytes"] != fmt.Sprint(1+33000*2) || len(r) != 32000 || r[0] != '\'' {
		t.Fatalf("guarded and truncated report: guarded=%s truncated=%s bytes=%s runes=%d", med["report_guarded"], med["report_truncated"], med["report_bytes"], len(r))
	}
	crit := f.find("id", fmt.Sprint(x.fCrit1))
	if crit["name"] != "'"+fxQuotedName[:len(fxQuotedName)-len("@cmd")]+"'@cmd" || crit["title"] != crit["name"] {
		t.Fatalf("guarded name: %q (title %q)", crit["name"], crit["title"])
	}
	steps := b.table(t, "finding_steps.csv").find("activity_id", fmt.Sprint(x.a["medUse"]))
	if steps == nil || steps["command"] != "'"+fxHyperlink || steps["command_guarded"] != "true" {
		t.Fatalf("guarded command: %v", steps)
	}
	res := b.table(t, "activity.csv").find("id", fmt.Sprint(x.a["medRes"]))
	if res == nil || res["detail"] != "Result; '=1+1 after semicolon" || res["detail_guarded"] != "true" || res["is_error"] != "true" {
		t.Fatalf("mid-cell guard: %v", res)
	}
	m := b.manifest(t)
	if m.TruncatedCells < 2 || m.GuardedCells < 5 {
		t.Fatalf("manifest counters: truncated=%d guarded=%d", m.TruncatedCells, m.GuardedCells)
	}
}

func TestReportExportAuthenticationAndTaskResolution(t *testing.T) {
	e := newExportEnv(t, "rx_auth")
	x := e.buildExportFixture()
	path := exportPath(x.task, "")
	noStore := func(name string, w interface{ Header() http.Header }) {
		t.Helper()
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: Cache-Control is %q, want no-store", name, w.Header().Get("Cache-Control"))
		}
	}
	cases := []struct {
		name string
		mod  func(*http.Request)
		want int
	}{
		{"no credentials", func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		{"cookie only", func(r *http.Request) {
			r.Header.Del("Authorization")
			r.AddCookie(&http.Cookie{Name: "artex_token", Value: e.token})
		}, 401},
		{"token in the query only", func(r *http.Request) { r.Header.Del("Authorization"); r.URL.RawQuery = "token=" + e.token }, 401},
		{"invalid token in the header", func(r *http.Request) { r.Header.Set("Authorization", "Bearer not-a-token") }, 401},
		{"token with another key", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+forgedToken(t)) }, 401},
		{"not a bearer scheme", func(r *http.Request) { r.Header.Set("Authorization", "Basic "+e.token) }, 401},
		{"valid", func(r *http.Request) {}, 200},
	}
	for _, c := range cases {
		w := e.do("GET", path, "", c.mod)
		if w.Code != c.want {
			t.Errorf("%s: status %d, want %d", c.name, w.Code, c.want)
		}
		noStore(c.name, w)
		if c.want != 200 && w.Header().Get("Content-Disposition") != "" {
			t.Errorf("%s: an error response carries a download header", c.name)
		}
	}

	// task resolution
	archivedTask, err := e.m.CreateTaskWithOptions("Synthetic archived", "g", db.TaskCreateOptions{Name: "Synthetic archived"})
	if err != nil {
		t.Fatal(err)
	}
	var archivedID, deletedID int64
	fmt.Sscan(archivedTask.ID, &archivedID)
	e.exec(`UPDATE tasks SET archived_at=now() WHERE id=$1`, archivedID)
	delTask, err := e.m.CreateTaskWithOptions("Synthetic deleted task", "g", db.TaskCreateOptions{Name: "Synthetic deleted"})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Sscan(delTask.ID, &deletedID)
	e.exec(`UPDATE tasks SET deleted_at=now() WHERE id=$1`, deletedID)
	for name, p := range map[string]string{
		"unknown":     exportPath(x.task+9000, ""),
		"archived":    exportPath(archivedID, ""),
		"deleted":     exportPath(deletedID, ""),
		"not numeric": "/api/tasks/abc/report/export",
		"bad param":   exportPath(x.task, "activity=nope"),
	} {
		w := e.do("GET", p, "")
		want := 404
		if name == "bad param" {
			want = 400
		}
		if w.Code != want {
			t.Errorf("%s: status %d, want %d (%s)", name, w.Code, want, w.Body.String())
		}
		noStore(name, w)
		if strings.Contains(w.Body.String(), "Synthetic") {
			t.Errorf("%s: the error body carries task data: %s", name, w.Body.String())
		}
	}
	e.assertNoStaging()
	e.assertNoOpenTransaction()
}

func TestReportExportAnswers413WithoutAPartialResponse(t *testing.T) {
	restoreExportSeams(t)
	e := newExportEnv(t, "rx_413")
	x := e.buildExportFixture()
	for _, query := range []string{"", "activity=full", "activity=none"} {
		reportExportMaxBytes = 2048
		w := e.export(x.task, query)
		if w.Code != 413 {
			t.Fatalf("query %q: status %d, want 413", query, w.Code)
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Disposition") != "" || strings.Contains(w.Header().Get("Content-Type"), "zip") {
			t.Errorf("query %q: headers of a 413: %v", query, w.Header())
		}
		if got := strings.TrimSpace(w.Body.String()); got != `{"error":"the report is too large to export"}` {
			t.Errorf("query %q: body %q", query, got)
		}
		e.assertNoStaging()
		e.assertNoOpenTransaction()
	}
	// The limit is on the whole bundle, the manifest included. The manifest names the limit, so the
	// size is found by settling on the number of digits first.
	bundleSize := func(max int64) int64 {
		t.Helper()
		reportExportMaxBytes = max
		var total int64
		for _, data := range e.mustExport(x.task, "").files {
			total += int64(len(data))
		}
		return total
	}
	total := bundleSize(2 << 30)
	total = bundleSize(total)
	total = bundleSize(total)
	reportExportMaxBytes = total
	if w := e.export(x.task, ""); w.Code != 200 {
		t.Fatalf("a limit equal to the bundle size: status %d", w.Code)
	}
	reportExportMaxBytes = total - 1
	if w := e.export(x.task, ""); w.Code != 413 {
		t.Fatalf("a limit one byte below the bundle size: status %d", w.Code)
	}
}

func TestReportExportFailureNeverYields200(t *testing.T) {
	restoreExportSeams(t)
	e := newExportEnv(t, "rx_fail")
	x := e.buildExportFixture()

	assertFailed := func(name string, w interface {
		Header() http.Header
	}, code int, body string) {
		t.Helper()
		if code == 200 || strings.Contains(w.Header().Get("Content-Type"), "zip") || w.Header().Get("Content-Disposition") != "" {
			t.Errorf("%s: a response that looks like a download (status %d)", name, code)
		}
		if code != 500 {
			t.Errorf("%s: status %d, want 500", name, code)
		}
		if strings.Contains(body, "Synthetic") || strings.Contains(body, "activity") || strings.Contains(body, "pq:") || strings.Contains(body, "report export:") {
			t.Errorf("%s: the error body is not the fixed message: %s", name, body)
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: no no-store on the error", name)
		}
		e.assertNoStaging()
		e.assertNoOpenTransaction()
	}

	// a row that cannot be read mid-iteration (scan error in an iterator)
	e.exec(`UPDATE findings SET asset_ids='["x"]' WHERE id=$1`, x.fLow)
	w := e.export(x.task, "")
	assertFailed("unreadable row", w, w.Code, w.Body.String())
	e.exec(`UPDATE findings SET asset_ids='[]' WHERE id=$1`, x.fLow)

	// the hook stands for a failure in the middle of the activity stream, at validation and while serving
	for _, point := range []string{"activity_row", "validate", "serve"} {
		reportExportHook = func(p string) error {
			if p == point {
				return errors.New("injected failure at " + p)
			}
			return nil
		}
		w := e.export(x.task, "")
		assertFailed("failure at "+point, w, w.Code, w.Body.String())
	}

	// the request context ends in the middle of the stream
	ctx, cancel := context.WithCancel(context.Background())
	reportExportHook = func(p string) error {
		if p == "activity_row" {
			cancel()
		}
		return nil
	}
	w = e.export(x.task, "", func(r *http.Request) { *r = *r.WithContext(ctx) })
	assertFailed("cancelled in the stream", w, w.Code, w.Body.String())

	// the request context was already cancelled
	reportExportHook = nil
	ctx2, cancel2 := context.WithCancel(context.Background())
	cancel2()
	w = e.export(x.task, "", func(r *http.Request) { *r = *r.WithContext(ctx2) })
	assertFailed("cancelled before the start", w, w.Code, w.Body.String())

	// a deadline that is already over
	reportExportDeadline = time.Nanosecond
	w = e.export(x.task, "")
	assertFailed("deadline", w, w.Code, w.Body.String())
	reportExportDeadline = 10 * time.Minute

	// and the export works again afterwards
	if w := e.export(x.task, ""); w.Code != 200 {
		t.Fatalf("export after the failures: %d", w.Code)
	}
}

func TestReportExportClosesTheTransactionBeforeValidatingAndServing(t *testing.T) {
	restoreExportSeams(t)
	e := newExportEnv(t, "rx_close")
	x := e.buildExportFixture()
	seen := map[string]int32{}
	reportExportHook = func(p string) error {
		if p == "validate" || p == "serve" {
			seen[p] = int32(e.pg.Stats().InUse)
		}
		return nil
	}
	if w := e.export(x.task, ""); w.Code != 200 {
		t.Fatalf("status %d", w.Code)
	}
	for _, p := range []string{"validate", "serve"} {
		n, ok := seen[p]
		if !ok {
			t.Fatalf("the hook was not reached at %q", p)
		}
		if n != 0 {
			t.Errorf("%d connections in use at %q: the transaction is still open", n, p)
		}
	}
}

func TestReportExportStagingIsPrivateAndRemoved(t *testing.T) {
	restoreExportSeams(t)
	e := newExportEnv(t, "rx_stage")
	x := e.buildExportFixture()
	var checked bool
	reportExportHook = func(p string) error {
		if p != "validate" {
			return nil
		}
		root := e.stagingRoot()
		rootInfo, err := os.Stat(root)
		if err != nil {
			return err
		}
		if rootInfo.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("staging root mode %o", rootInfo.Mode().Perm())
		}
		dirs, err := os.ReadDir(root)
		if err != nil || len(dirs) != 1 {
			return fmt.Errorf("staging root has %d entries (%v)", len(dirs), err)
		}
		dirInfo, err := dirs[0].Info()
		if err != nil || dirInfo.Mode().Perm() != 0o700 {
			return fmt.Errorf("staging directory mode %v (%v)", dirInfo.Mode(), err)
		}
		files, err := os.ReadDir(filepath.Join(root, dirs[0].Name()))
		if err != nil || len(files) == 0 {
			return fmt.Errorf("staging directory is empty (%v)", err)
		}
		for _, f := range files {
			info, err := f.Info()
			if err != nil || info.Mode().Perm() != 0o600 || !info.Mode().IsRegular() {
				return fmt.Errorf("staged file %s has mode %v (%v)", f.Name(), info.Mode(), err)
			}
		}
		checked = true
		return nil
	}
	if w := e.export(x.task, ""); w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	if !checked {
		t.Fatal("the staging directory was not inspected")
	}
	e.assertNoStaging()
}

// auditLine finds the single audit line in a captured log.
func auditLines(logged string) []string {
	var out []string
	for _, l := range strings.Split(logged, "\n") {
		if strings.Contains(l, "[report-export] ") {
			out = append(out, l)
		}
	}
	return out
}

func TestReportExportWritesOneContentFreeAuditLine(t *testing.T) {
	restoreExportSeams(t)
	e := newExportEnv(t, "rx_audit")
	x := e.buildExportFixture()
	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) })

	line := func(query string, mod ...func(*http.Request)) (string, int) {
		t.Helper()
		buf.Reset()
		w := e.export(x.task, query, mod...)
		lines := auditLines(buf.String())
		if len(lines) != 1 {
			t.Fatalf("query %q: %d audit lines in:\n%s", query, len(lines), buf.String())
		}
		return lines[0], w.Code
	}
	re := func(result string) *regexp.Regexp {
		return regexp.MustCompile(fmt.Sprintf(`^\[report-export\] task=%d operator=ARTEX remote=192\.0\.2\.7:4242 activity=linked findings=8 activity_rows=13 bytes=\d+ truncated_cells=0 duration_ms=\d+ result=%s$`, x.task, result))
	}
	l, code := line("activity=linked")
	if code != 200 || !re("ok").MatchString(l) {
		t.Fatalf("ok line (status %d): %q", code, l)
	}
	if l, _ := line("activity=none"); !strings.Contains(l, "activity=none findings=8 activity_rows=0 ") || !strings.HasSuffix(l, "result=ok") {
		t.Fatalf("none line: %q", l)
	}
	if l, _ := line("activity=full"); !strings.Contains(l, "activity=full findings=8 activity_rows=15 ") {
		t.Fatalf("full line: %q", l)
	}
	// the other results
	if l, code := line("activity=bogus"); code != 400 || !strings.HasSuffix(l, "result=denied") {
		t.Fatalf("bad parameter line (%d): %q", code, l)
	}
	// a request the global middleware lets through (token in a cookie) is refused by the route and audited
	if l, code := line("", func(r *http.Request) {
		r.Header.Del("Authorization")
		r.AddCookie(&http.Cookie{Name: "artex_token", Value: e.token})
	}); code != 401 || !strings.HasSuffix(l, "result=denied") {
		t.Fatalf("cookie-only line (%d): %q", code, l)
	}
	reportExportMaxBytes = 2048
	if l, code := line(""); code != 413 || !strings.HasSuffix(l, "result=limit") {
		t.Fatalf("limit line (%d): %q", code, l)
	}
	reportExportMaxBytes = 2 << 30
	reportExportHook = func(p string) error {
		if p == "activity_row" {
			return errors.New("injected failure with the text Synthetic finding")
		}
		return nil
	}
	if l, code := line(""); code != 500 || !strings.HasSuffix(l, "result=error") {
		t.Fatalf("error line (%d): %q", code, l)
	}
	reportExportHook = nil
	// a subject with control characters and spaces cannot forge a field
	tok := signedTokenWithSubject(t, e.s.jwtKey, "evil\nresult=ok operator=x")
	l, _ = line("", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok) })
	if strings.Contains(l, "\n") || strings.Count(l, " result=") != 1 || strings.Count(l, " operator=") != 1 {
		t.Fatalf("a hostile subject changed the line: %q", l)
	}
	// no cell text anywhere in the log
	for _, secretish := range []string{"Synthetic", "alice", fxAlicePw, "echo", "HYPERLINK"} {
		if strings.Contains(buf.String(), secretish) {
			t.Errorf("the log contains %q", secretish)
		}
	}
}

func TestReportExportSourceNamesNoSecretColumns(t *testing.T) {
	files, err := filepath.Glob("task_report_export*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("export sources: %v %v", files, err)
	}
	files = append(files, "bearer_header.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		// the server side reads through the snapshot API only: no SQL, none of the tables or columns that hold secrets
		for _, banned := range []string{"SELECT ", "FROM ", "finding_comments", "FindingComment", "api_key", "req_head", "resp_head", "llm_profiles", "task_credentials", "finding_retests"} {
			if strings.Contains(string(src), banned) {
				t.Errorf("%s mentions %q", f, banned)
			}
		}
	}
	dbSrc, err := os.ReadFile("../db/report_export.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(dbSrc), "finding_comments") {
		t.Error("db/report_export.go reads finding_comments")
	}
	// the secret columns are named only in the statements that need them
	for n, l := range strings.Split(string(dbSrc), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "//") || (!strings.Contains(l, "password") && !strings.Contains(l, "api_key")) {
			continue
		}
		if !strings.Contains(l, "FROM llm_profiles") && !strings.Contains(l, "FROM task_credentials") && !strings.Contains(l, "char_length(password)") {
			t.Errorf("db/report_export.go:%d names a secret column outside the secret statements: %s", n+1, strings.TrimSpace(l))
		}
	}
}

func forgedToken(t *testing.T) string {
	t.Helper()
	tok, err := signJWT([]byte("a signing key the server does not use, 32+ bytes"))
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func signedTokenWithSubject(t *testing.T, key []byte, subject string) string {
	t.Helper()
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject: subject, ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)), IssuedAt: jwt.NewNumericDate(time.Now()),
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}
