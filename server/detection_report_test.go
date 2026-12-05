package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// The task report and the findings exports with detections (issue #93).

const (
	reportCanary = "REPORTCANARY-3f9a"
	reportSample = "SECRET-SAMPLE-ROW-77"
)

// reportFixture gives the fixture finding a finished run: a validated Sigma rule (hit counts, a technology, an
// ATT&CK id that a spreadsheet would run), a native variant, and a telemetry gap rule whose validation detail holds
// a sample row. It returns a second finding of the same task that has no run.
func reportFixture(t *testing.T, a *ticketAPI) (bare int64) {
	t.Helper()
	pg := a.s.m.pg
	ctx := context.Background()
	run, _, created, err := pg.CreateFindingDetection(ctx, db.CreateDetectionInput{FindingID: a.finding, Path: "engine"})
	if err != nil || !created {
		t.Fatalf("create: %t %v", created, err)
	}
	if _, err := pg.ExecContext(ctx, `UPDATE finding_detections SET status='running', started_at=now(), claimed_at=now() WHERE id=$1`, run.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.ExecContext(ctx, `UPDATE finding_detections SET snapshot = jsonb_set(snapshot, '{assets}', $2::jsonb) WHERE id=$1`, run.ID,
		`[{"id":1,"url":"https://w.example/","technologies":["Imperva"],"service_name":"https","service_type":"http"}]`); err != nil {
		t.Fatal(err)
	}
	hits, none := 4, 0
	validated := db.DetectionRuleInput{Stage: "attempt", Format: "sigma", DataSource: "waf", Technology: "imperva",
		AttackTechniques: []string{"=cmd|' /C calc'!A0", "T1190"}, Title: "Probe `" + reportCanary + "`\nsecond line",
		Body: "title: x\n```\n<script>alert(1)</script>\n````\n" + reportCanary + "\n", Coverage: "covers the attempt",
		Validation: "validated", PositiveHits: &hits, BaselineHits: &none}
	variant := db.DetectionRuleInput{ParentRef: 1, Stage: "attempt", Format: "waf_imperva", Title: "variant", Body: "block /login"}
	gap := db.DetectionRuleInput{Stage: "success", Format: "sigma", DataSource: "waf", Technology: "imperva", Title: "gap", Body: "title: gap\n",
		Validation: "telemetry_gap", ValidationDetail: json.RawMessage(`{"sample_rows":["` + reportSample + `"]}`)}
	if err := pg.FinishFindingDetection(ctx, run.ID, db.DetectionFinish{Status: "completed", Outcome: "partial", Summary: "s",
		Rules: []db.DetectionRuleInput{validated, variant, gap}}); err != nil {
		t.Fatal(err)
	}
	f, err := pg.GetFinding(a.finding)
	if err != nil || f == nil {
		t.Fatal(f, err)
	}
	bare, err = pg.AddFinding(a.taskID, 0, "xss", "Bare finding", "low", "no detection here", "ev", "tester", nil)
	if err != nil {
		t.Fatal(err)
	}
	return bare
}

var generatedAtLine = regexp.MustCompile(`(?m)^- \*\*Generated at\*\*:.*\n`)

func (a *ticketAPI) exportBody(format string, ids ...int64) (int, string) {
	a.t.Helper()
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = fmt.Sprint(id)
	}
	w := a.get(fmt.Sprintf("/api/exploration/findings/export?format=%s&scope=selected&ids=%s", format, strings.Join(parts, ",")))
	body := w.Body.String()
	if format == "md-zip" && w.Code == 200 {
		body = zipText(a.t, w)
	}
	return w.Code, generatedAtLine.ReplaceAllString(body, "")
}

func zipText(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	text := map[string]string{}
	for _, e := range zr.File {
		rc, err := e.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, e.Name)
		text[e.Name] = generatedAtLine.ReplaceAllString(string(raw), "")
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		b.WriteString("== " + n + "\n" + text[n])
	}
	return b.String()
}

func (a *ticketAPI) reportBody() (int, string) {
	a.t.Helper()
	w := a.get(fmt.Sprintf("/api/report?task=%d", a.taskID))
	return w.Code, generatedAtLine.ReplaceAllString(w.Body.String(), "")
}

// With the switch off, nothing changes: not a word, not a byte, whether or not the finding has runs.
func TestReportAndExportsAreUnchangedWithDetectionOff(t *testing.T) {
	a := newTicketAPI(t)
	a.s.det.enabled = false
	formats := []string{"md-single", "md-zip", "csv", "json"}
	before := map[string]string{}
	for _, f := range formats {
		code, body := a.exportBody(f, a.finding)
		if code != 200 {
			t.Fatalf("export %s: %d", f, code)
		}
		before[f] = body
	}
	code, rep := a.reportBody()
	if code != 200 {
		t.Fatalf("report: %d", code)
	}
	before["report"] = rep

	reportFixture(t, a)
	for _, f := range formats {
		_, body := a.exportBody(f, a.finding)
		if body != before[f] {
			t.Errorf("%s export changed with a run in the database and the switch off:\n--- before ---\n%s\n--- after ---\n%s", f, before[f], body)
		}
	}
	if _, rep := a.reportBody(); rep != before["report"] {
		t.Errorf("the task report changed with the switch off:\n%s\n---\n%s", before["report"], rep)
	}
	for name, body := range before {
		if strings.Contains(strings.ToLower(body), "detection") {
			t.Errorf("%s mentions detections with the switch off: %s", name, body)
		}
	}
}

// With the switch on every output has the detections of the right finding, and says "No detection generated" for a
// finding without a run.
func TestReportAndExportsCarryDetections(t *testing.T) {
	a := newTicketAPI(t)
	a.s.det.enabled = true
	bare := reportFixture(t, a)

	// Markdown, single file and zip.
	for _, format := range []string{"md-single", "md-zip"} {
		code, body := a.exportBody(format, a.finding, bare)
		if code != 200 {
			t.Fatalf("%s: %d", format, code)
		}
		for _, want := range []string{"Detections", "validated (attack window 4 hit(s), baseline 0 hit(s))", "telemetry gap", "Telemetry gaps",
			"native variant (WAF (Imperva)), not validated", "block /login", noDetectionGenerated} {
			if !strings.Contains(body, want) {
				t.Errorf("%s lacks %q:\n%s", format, want, body)
			}
		}
		if strings.Contains(body, reportSample) || strings.Contains(body, "sample_rows") {
			t.Errorf("%s carries telemetry sample rows", format)
		}
		// The body holds a run of four backticks: its fence must be longer, and the title is one line in a code span.
		if !strings.Contains(body, "`````yaml\ntitle: x\n```\n<script>alert(1)</script>\n````\n") {
			t.Errorf("%s: the rule body is not fenced safely:\n%s", format, body)
		}
		if strings.Contains(body, "Probe `"+reportCanary+"`\nsecond") {
			t.Errorf("%s: the title was not made one line", format)
		}
	}
	// A finding with no run says so, and one with a run does not.
	_, single := a.exportBody("md-single", bare)
	if !strings.Contains(single, noDetectionGenerated) || strings.Contains(single, "Latest run") {
		t.Errorf("finding without a run:\n%s", single)
	}

	// CSV: five columns appended, the technology with a formula is guarded, counts are those of the Sigma rules.
	_, raw := a.exportBody("csv", a.finding, bare)
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(raw, "\ufeff"))).ReadAll()
	if err != nil {
		t.Fatalf("csv: %v\n%s", err, raw)
	}
	if len(rows) != 3 {
		t.Fatalf("csv rows = %d", len(rows))
	}
	head := rows[0]
	if got := head[len(head)-5:]; strings.Join(got, "|") != "Detection Status|Detection Rules Total|Detection Validated|Detection Telemetry Gaps|Attack Techniques" {
		t.Errorf("csv header tail = %v", got)
	}
	byID := map[string][]string{}
	for _, r := range rows[1:] {
		byID[r[0]] = r[len(r)-5:]
	}
	if got := byID[fmt.Sprint(a.finding)]; got[0] != "partial" || got[1] != "2" || got[2] != "1" || got[3] != "1" {
		t.Errorf("csv detection cells of the finding = %v", got)
	} else if tech := got[4]; strings.HasPrefix(tech, "=") || !strings.Contains(tech, "T1190") || !strings.Contains(tech, "cmd") {
		t.Errorf("attack techniques cell = %q: a formula must be guarded and the real id kept", tech)
	}
	if got := byID[fmt.Sprint(bare)]; strings.Join(got, "|") != "none|0|0|0|" {
		t.Errorf("csv detection cells of the bare finding = %v", got)
	}

	// JSON: the latest run and its rules, variants nested, no validation detail.
	_, js := a.exportBody("json", a.finding, bare)
	if strings.Contains(js, reportSample) || strings.Contains(js, "validation_detail") {
		t.Errorf("json carries validation detail: %s", js)
	}
	var items []struct {
		ID         json.Number         `json:"id"`
		Detections *db.DetectionExport `json:"detections"`
	}
	if err := json.Unmarshal([]byte(js), &items); err != nil {
		t.Fatalf("json: %v\n%s", err, js)
	}
	if len(items) != 2 {
		t.Fatalf("json items = %d", len(items))
	}
	for _, it := range items {
		switch it.ID.String() {
		case fmt.Sprint(a.finding):
			e := it.Detections
			if e == nil || e.Status != "completed" || len(e.Rules) != 2 || len(e.Rules[0].Variants) != 1 {
				t.Fatalf("json detections of the finding = %+v", e)
			}
			if v := e.Rules[0].Variants[0]; v.Validation != "unvalidated" || v.Format != "waf_imperva" || v.PositiveHits != nil {
				t.Errorf("json variant = %+v", v)
			}
			if e.Rules[0].PositiveHits == nil || *e.Rules[0].PositiveHits != 4 {
				t.Errorf("json hit counts = %+v", e.Rules[0])
			}
		default:
			if it.Detections != nil {
				t.Errorf("json detections of the bare finding = %+v", it.Detections)
			}
		}
	}

	// The task report: the coverage summary at the top, the subsection under the finding.
	code, rep := a.reportBody()
	if code != 200 {
		t.Fatalf("report: %d", code)
	}
	for _, want := range []string{"## Detection coverage", "Findings: **2**", "Findings with a detection run: 1", "#### Detections", "block /login", "native variant (WAF (Imperva)), not validated"} {
		if !strings.Contains(rep, want) {
			t.Errorf("the task report lacks %q:\n%s", want, rep)
		}
	}
	if strings.Index(rep, "## Detection coverage") > strings.Index(rep, "## Findings") {
		t.Error("the coverage summary is not above the findings")
	}
	if strings.Contains(rep, reportSample) {
		t.Error("the task report carries a sample row")
	}
}

const noDetectionGenerated = "No detection generated."

// A run in progress and a failed run are told apart from "no detection".
func TestReportShowsRunStateWithoutRules(t *testing.T) {
	a := newTicketAPI(t)
	a.s.det.enabled = true
	// A pending engine run is claimable by the workers of any later test on this database: remove it afterwards.
	t.Cleanup(func() {
		_, _ = a.s.m.pg.Exec(`DELETE FROM finding_detections WHERE finding_id=$1`, a.finding)
	})
	if _, _, created, err := a.s.m.pg.CreateFindingDetection(context.Background(), db.CreateDetectionInput{FindingID: a.finding, Path: "engine"}); err != nil || !created {
		t.Fatal(created, err)
	}
	_, body := a.exportBody("md-single", a.finding)
	if !strings.Contains(body, "Latest run: running") || !strings.Contains(body, noDetectionGenerated) {
		t.Errorf("running run:\n%s", body)
	}
	_, raw := a.exportBody("csv", a.finding)
	if !strings.Contains(raw, "running,0,0,0,") {
		t.Errorf("csv of a running run: %s", raw)
	}
}

// Nothing an agent runs reads a report or an export (issue #87 rule 5, point 4 of #93): no file under agent/ imports
// the report package, and the files of the module that do are the HTTP handlers of the downloads.
func TestReportAndExportsAreNotReadByAgents(t *testing.T) {
	root := moduleRoot(t)
	const importLine = `"github.com/mkilijanek/artex/report"`
	allowed := map[string]bool{
		"server/server.go":                   true, // getReport and findingsExport
		"server/finding_traffic_export.go":   true, // the per-finding zip of the export
		"server/detection_report.go":         true, // the detection data of the two handlers above
		"server/task_report_export.go":       true, // the CSV bundle download
		"server/task_report_export_build.go": true,
		"server/task_report_export_files.go": true,
	}
	var importers []string
	for file, text := range goSources(t, root, ".") {
		if strings.Contains(text, importLine) {
			importers = append(importers, file)
			if strings.HasPrefix(file, "agent/") || strings.HasPrefix(file, "db/") || strings.HasPrefix(file, "intercept/") {
				t.Errorf("%s imports the report package: a report or export would be readable by agents", file)
			}
			if !allowed[file] {
				t.Errorf("%s imports the report package: add it to the list only after checking that no agent path reaches it", file)
			}
		}
	}
	if len(importers) < 4 {
		t.Fatalf("the guard sees %d importers: it would be vacuous", len(importers))
	}
	// No agent tool names the handlers' data helpers.
	for file, text := range goSources(t, root, "agent") {
		for _, name := range []string{"exportDetections", "taskReportDetections", "DetectionExportsForFindings"} {
			if strings.Contains(text, name) {
				t.Errorf("%s uses %s", file, name)
			}
		}
	}
	if _, err := os.Stat(root + "/server/detection_report.go"); err != nil {
		t.Fatal(err)
	}
}

// The real archive job (package written and extracted, manifest read, restore payload): detections go in with the
// finding and come back with the same run, rule and parent mapping; an export of the restored findings is the
// export from before.
func TestDetectionsSurviveTheArchiveJob(t *testing.T) {
	a := newTicketAPI(t)
	a.s.ctx = context.Background()
	a.s.det.enabled = true
	bare := reportFixture(t, a)
	pg := a.s.m.pg
	ids := []int64{a.finding, bare}
	export := func() string {
		m, err := pg.DetectionExportsForFindings(context.Background(), ids)
		if err != nil {
			t.Fatal(err)
		}
		blob, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return string(blob)
	}
	dump := func() string {
		var s string
		if err := pg.QueryRow(`SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.id)::text,'[]') FROM detection_rules r WHERE r.finding_id=ANY($1::bigint[])`, ids).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	beforeExport, beforeRules := export(), dump()
	if !strings.Contains(beforeExport, reportCanary) {
		t.Fatalf("the fixture export lacks the rule: %s", beforeExport)
	}
	if err := a.s.m.SetTaskPaused(fmt.Sprint(a.taskID), true); err != nil {
		t.Fatal(err)
	}
	job, err := pg.QueueTaskArchive(a.taskID)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.s.runOneTaskArchiveJob(); err != nil {
		t.Fatalf("archive job: %v", err)
	}
	if f, _ := pg.GetFinding(a.finding); f != nil {
		t.Fatal("the archive kept the finding in the hot store")
	}
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM detection_rules WHERE finding_id=ANY($1::bigint[])`, ids).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rules left in the hot store: %d %v", n, err)
	}
	if _, err = pg.QueueTaskArchiveRestore(job.ID); err != nil {
		t.Fatal(err)
	}
	if err = a.s.runOneTaskArchiveJob(); err != nil {
		t.Fatalf("restore job: %v", err)
	}
	if got := export(); got != beforeExport {
		t.Errorf("the export after the restore differs:\n got  %s\nwant %s", got, beforeExport)
	}
	if got := dump(); got != beforeRules {
		t.Errorf("the rules after the restore differ:\n got  %s\nwant %s", got, beforeRules)
	}
}
