package agent

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Onda 13: the CVSS pipeline existed end to end (migrations, API, exports, painel)
// with NO producer — measured 2026-12-06 on the live DB: 102 findings, zero with a
// vector. report_finding is the tool every agent already calls when it confirms a
// defect, so scoring rides on it instead of adding a second surface the model has
// to remember to use.

func callReportFindingText(t *testing.T, ts *ToolSet, payload map[string]any) string {
	t.Helper()
	raw, _ := json.Marshal(payload)
	res, err := ts.addFinding().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("report_finding Call error: %v", err)
	}
	return res.Flatten()
}

// findingCVSSRow reads back what the pipeline persisted for a reported finding,
// addressed by the findings-table id the tool returned (the name is not unique per
// task across runs, and the id is the handle every other surface uses).
func findingCVSSRow(t *testing.T, d *db.DB, findingID string) (vector string, score float64, found bool) {
	t.Helper()
	err := d.QueryRow(`SELECT coalesce(cvss_vector,''), coalesce(cvss_score,0) FROM findings WHERE id=$1`, findingID).
		Scan(&vector, &score)
	if err != nil {
		return "", 0, false
	}
	return vector, score, true
}

// reportedFindingID pulls the findings-table id out of the tool's first line/JSON.
func reportedFindingID(t *testing.T, out string) string {
	t.Helper()
	m := regexp.MustCompile(`"finding_id":"?([0-9]+)"?`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no finding_id in the tool result:\n%s", out)
	}
	return m[1]
}

func TestReportFindingScoresCVSS(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTaskWithOptions("onda13 cvss producer", "score the finding it reports", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	tools := NewToolSet(d.Exploration(task.ExplorationID), "worker-cvss")
	tools.SetTaskID(task.ID)

	const happyName = "cvss-producer-happy.invalid"
	out := callReportFindingText(t, tools, map[string]any{
		"vulnclass":   "sqli",
		"name":        happyName,
		"severity":    "high",
		"summary":     "boolean-based blind SQLi in /search",
		"evidence":    "sqlmap confirmed; true/false responses differ by 1.8s",
		"cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
	})
	if !strings.Contains(out, "finding recorded") {
		t.Fatalf("finding was not recorded: %s", out)
	}
	vec, score, ok := findingCVSSRow(t, d, reportedFindingID(t, out))
	if !ok {
		t.Fatalf("no findings row for %s\n%s", happyName, out)
	}
	t.Logf("happy output: %s", out)
	if vec == "" || score == 0 {
		t.Errorf("vector=%q score=%v — the vector was accepted by the schema but never scored", vec, score)
	}
	if want := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"; vec != want {
		t.Errorf("stored vector = %q, want canonical %q", vec, want)
	}
	if score < 7.4 || score > 7.6 {
		t.Errorf("score = %v, want 7.5 (C:H with no I/A impact)", score)
	}
	if !strings.Contains(strings.ToLower(out), "cvss") {
		t.Errorf("the tool result does not mention the score it just wrote:\n%s", out)
	}

	// A bad vector must not discard the finding: the calculator rejects it, the
	// note says so, and the row stays unscored.
	const badName = "cvss-producer-bad.invalid"
	bad := callReportFindingText(t, tools, map[string]any{
		"vulnclass":   "xss",
		"name":        badName,
		"severity":    "medium",
		"summary":     "reflected XSS in the search box",
		"evidence":    "payload echoed unescaped",
		"cvss_vector": "AV:X/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
	})
	if !strings.Contains(bad, "finding recorded") {
		t.Fatalf("bad vector lost the finding entirely: %s", bad)
	}
	bvec, bscore, ok := findingCVSSRow(t, d, reportedFindingID(t, bad))
	if !ok {
		t.Fatalf("no findings row for %s\n%s", badName, bad)
	}
	if bvec != "" || bscore != 0 {
		t.Errorf("invalid vector was persisted anyway: vector=%q score=%v", bvec, bscore)
	}
	if !strings.Contains(strings.ToLower(bad), "cvss") {
		t.Errorf("the rejection is invisible to the caller:\n%s", bad)
	}
}
