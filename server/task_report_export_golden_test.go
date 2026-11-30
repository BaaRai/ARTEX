package server

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The golden files are the bundle of the synthetic fixture. ARTEX_GOLDEN_DUMP=1 prints them (base64,
// between marker lines) instead of comparing, so that a changed contract is reviewed and then
// refreshed on purpose.

var generatedAtRe = regexp.MustCompile(`"generated_at":\s*"[^"]*"`)

// goldenView returns the members of a bundle as they are compared: the manifest without the
// time of the run.
func goldenView(b bundle) map[string][]byte {
	out := map[string][]byte{}
	for name, data := range b.files {
		if name == "manifest.json" {
			data = generatedAtRe.ReplaceAll(data, []byte(`"generated_at": "GENERATED_AT"`))
		}
		out[name] = data
	}
	return out
}

func TestReportExportGolden(t *testing.T) {
	e := newExportEnv(t, "rx_gold")
	x := e.buildExportFixture()
	views := goldenView(e.mustExport(x.task, "activity=linked"))
	views["activity.full.csv"] = goldenView(e.mustExport(x.task, "activity=full"))["activity.csv"]
	views["manifest.none.json"] = goldenView(e.mustExport(x.task, "activity=none"))["manifest.json"]

	if os.Getenv("ARTEX_GOLDEN_DUMP") == "1" {
		for name, data := range views {
			fmt.Printf("=====GOLDEN %s BEGIN=====\n%s\n=====GOLDEN %s END=====\n", name, base64.StdEncoding.EncodeToString(data), name)
		}
		return
	}
	dir := filepath.Join("testdata", "report_export")
	for name, got := range views {
		want, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Errorf("%s: no golden file (%v); run with ARTEX_GOLDEN_DUMP=1", name, err)
			continue
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs from its golden file\n got:  %q\n want: %q", name, clip(got), clip(want))
		}
	}
}

func clip(b []byte) string {
	if len(b) > 1500 {
		return string(b[:1500]) + "..."
	}
	return string(b)
}

// Every severity rank, the ties inside a rank and the order of every file.
func TestReportExportOrdersFindingsAndSteps(t *testing.T) {
	e := newExportEnv(t, "rx_order")
	x := e.buildExportFixture()
	b := e.mustExport(x.task, "")
	id := func(v int64) string { return fmt.Sprint(v) }

	// severity rank (critical, high, medium, low, other; case-insensitive), then id
	f := b.table(t, "findings.csv")
	sameList(t, "findings.csv order", f.col("id"), idStrs(x.fCrit2, x.fCrit1, x.fHigh, x.fMed, x.fMed2, x.fLow, x.fInfo, x.fBlank))
	sameList(t, "severities as stored", f.col("severity"), []string{"critical", "critical", "High", "medium", "Medium", "LOW", "Informational", ""})
	if got := f.find("id", id(x.fBlank))["title"]; got != "synthetic-class" {
		t.Errorf("title of a finding without a name: %q", got)
	}

	// retests: (finding_id, id), the latest and the latest completed one
	r := b.table(t, "retests.csv")
	sameList(t, "retests.csv order", r.col("id"), idStrs(x.retestStopped, x.retestPending, x.retestA, x.retestB))
	if row := r.find("id", id(x.retestA)); row["duration_ms"] != "300000" || row["started_at"] != "2026-03-01 10:00:00" || row["finished_at"] != "2026-03-01 10:05:00" ||
		row["summary"] != "summary r-a" || row["evidence"] != "evidence r-a" || row["conversation_id"] != "" {
		t.Errorf("retest row: %v", row)
	}
	if row := r.find("id", id(x.retestStopped)); row["duration_ms"] != "" || row["finished_at"] != "" {
		t.Errorf("stopped retest row: %v", row)
	}
	for _, name := range []string{"findings.csv", "retests.csv"} {
		if bytes.Contains(b.files[name], []byte("snapshot_marker")) {
			t.Errorf("%s carries the retest snapshot", name)
		}
	}
	crit := f.find("id", id(x.fCrit1))
	if crit["retest_count"] != "2" || crit["last_retest_id"] != id(x.retestB) || crit["last_retest_status"] != "failed" || crit["last_retest_verdict"] != "" ||
		crit["last_completed_retest_id"] != id(x.retestA) || crit["last_completed_retest_verdict"] != "reproduced" ||
		crit["last_completed_retest_finished_at"] != "2026-03-01 10:05:00" || crit["last_retest_finished_at"] != "2026-03-02 10:01:00" ||
		crit["last_retest_started_at"] != "2026-03-02 10:00:00" {
		t.Errorf("critical finding retest columns: %v", crit)
	}
	if none := f.find("id", id(x.fMed)); none["retest_count"] != "0" || none["last_retest_id"] != "" || none["last_retest_status"] != "" || none["last_completed_retest_id"] != "" {
		t.Errorf("finding without retests: %v", none)
	}
	if pend := f.find("id", id(x.fHigh)); pend["retest_count"] != "1" || pend["last_retest_status"] != "pending" || pend["last_completed_retest_id"] != "" || pend["last_retest_started_at"] != "" {
		t.Errorf("finding with a pending retest: %v", pend)
	}
	if crit["status"] != "fixed" || crit["ticket_id"] != "TCK-1" || crit["report"] != "Report of the critical finding" || crit["report_stale"] != "true" || crit["asset_count"] != "0" {
		t.Errorf("critical finding columns: %v", crit)
	}

	// finding_steps.csv: (finding_id, seq); reproduction.csv: (severity rank, finding_id, seq)
	type key struct{ finding, seq string }
	var stepKeys []key
	for _, row := range b.table(t, "finding_steps.csv").rows {
		stepKeys = append(stepKeys, key{row["finding_id"], row["seq"]})
	}
	var wantSteps []key
	for _, fid := range []int64{x.fMed, x.fHigh, x.fCrit1} {
		n := map[int64]int{x.fMed: 2, x.fHigh: 4, x.fCrit1: 9}[fid]
		for seq := 1; seq <= n; seq++ {
			wantSteps = append(wantSteps, key{id(fid), fmt.Sprint(seq)})
		}
	}
	if fmt.Sprint(stepKeys) != fmt.Sprint(wantSteps) {
		t.Fatalf("finding_steps.csv order:\n got  %v\n want %v", stepKeys, wantSteps)
	}
	rep := b.table(t, "reproduction.csv")
	var repKeys []key
	for _, row := range rep.rows {
		repKeys = append(repKeys, key{row["finding_id"], row["seq"]})
	}
	wantRep := []key{{id(x.fCrit2), ""}, {id(x.fCrit1), "1"}, {id(x.fCrit1), "3"}, {id(x.fCrit1), "5"}, {id(x.fCrit1), "7"}, {id(x.fCrit1), "9"},
		{id(x.fHigh), "1"}, {id(x.fHigh), "3"}, {id(x.fMed), "1"}, {id(x.fMed2), ""}, {id(x.fLow), ""}, {id(x.fInfo), ""}, {id(x.fBlank), ""}}
	if fmt.Sprint(repKeys) != fmt.Sprint(wantRep) {
		t.Fatalf("reproduction.csv order:\n got  %v\n want %v", repKeys, wantRep)
	}
	// a finding without steps is one row with empty step cells; the finding cells are filled
	row := rep.rows[0]
	if row["severity"] != "critical" || row["title"] != "Synthetic finding critical two" || row["phase"] != "" || row["activity_id"] != "" || row["command"] != "" || row["result_activity_id"] != "" {
		t.Errorf("row of a finding without steps: %v", row)
	}
	// the result is folded into the row of its tool_use
	first := rep.rows[1]
	if first["activity_id"] != id(x.a["i1Use"]) || first["command"] != "echo i1" || first["result_activity_id"] != id(x.a["i1Res"]) || first["result_is_error"] != "false" ||
		first["result_excerpt"] != "i1" || first["intent_node_id"] != id(x.i1) || first["intent_summary"] != "Synthetic intent one" || first["phase"] != "before" ||
		first["last_retest_verdict"] != "" || first["last_retest_finished_at"] != "2026-03-02 10:01:00" {
		t.Errorf("reproduction row: %v", first)
	}
	last := rep.rows[5]
	if last["activity_id"] != id(x.a["i2Use3"]) || last["phase"] != "after" || last["result_activity_id"] != "" || last["result_is_error"] != "" || last["result_excerpt"] != "" {
		t.Errorf("a tool_use without a result: %v", last)
	}
	med := rep.find("activity_id", id(x.a["medUse"]))
	if med["result_activity_id"] != id(x.a["medRes"]) || med["result_is_error"] != "true" || med["result_excerpt"] != "Result; '=1+1 after semicolon" || med["command"] != "'"+fxHyperlink {
		t.Errorf("error result of a guarded command: %v", med)
	}
}

// No string cell of any file can start a formula, at the start or after a semicolon.
func TestReportExportEveryStringCellIsGuarded(t *testing.T) {
	e := newExportEnv(t, "rx_guard")
	x := e.buildExportFixture()
	e.exec(`UPDATE findings SET summary='=2+2', evidence='-1+1; +x', report=E'\t@tab' WHERE id=$1`, x.fLow)
	e.exec(`UPDATE tasks SET description='@sum', goal='＝full width' WHERE id=$1`, x.task)
	trigger := regexp.MustCompile(`^[=+\-@\t\r＝＋－＠]`)
	afterSemi := regexp.MustCompile(`;[ ]*[=+\-@＝＋－＠]`)
	number := regexp.MustCompile(`^-?\d+$`)
	for _, query := range []string{"activity=linked", "activity=full"} {
		b := e.mustExport(x.task, query)
		cells := 0
		for name := range b.files {
			if !strings.HasSuffix(name, ".csv") {
				continue
			}
			tb := b.table(t, name)
			for _, row := range tb.rows {
				for col, v := range row {
					cells++
					if number.MatchString(v) {
						continue
					}
					if trigger.MatchString(v) || afterSemi.MatchString(v) {
						t.Errorf("%s %s: cell %q can start a formula", name, col, v)
					}
				}
			}
		}
		if cells == 0 {
			t.Fatal("no cells inspected")
		}
	}
}

// Two exports of an unchanged task are identical except for the time of the run.
func TestReportExportIsDeterministic(t *testing.T) {
	restoreExportSeams(t)
	e := newExportEnv(t, "rx_det")
	x := e.buildExportFixture()
	for _, query := range []string{"activity=linked", "activity=full", "activity=none"} {
		a := goldenView(e.mustExport(x.task, query))
		b := goldenView(e.mustExport(x.task, query))
		for name, data := range a {
			if !bytes.Equal(data, b[name]) {
				t.Errorf("%s (%s): two exports differ", name, query)
			}
		}
		if len(a) != len(b) {
			t.Errorf("%s: member sets differ", query)
		}
	}
	// The result does not depend on how the on-disk sort splits its chunks.
	want := goldenView(e.mustExport(x.task, "activity=linked"))
	var chunks int
	reportSortChunkBytes = 300
	reportExportObserver = func(s reportBuildStats) { chunks = s.SortChunks }
	got := goldenView(e.mustExport(x.task, "activity=linked"))
	if chunks < 4 {
		t.Fatalf("the on-disk sort used %d chunks with a 300-byte chunk size", chunks)
	}
	for name, data := range want {
		if !bytes.Equal(data, got[name]) {
			t.Errorf("%s differs when the sort is split into chunks", name)
		}
	}
}
