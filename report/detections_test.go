package report

import (
	"encoding/csv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
)

func intp(n int) *int { return &n }

func sampleExport() *db.DetectionExport {
	return &db.DetectionExport{RunID: 5, Path: "engine", TriggerKind: "manual", Status: "completed", Outcome: "partial",
		Rules: []db.DetectionRuleExport{
			{ID: 1, Stage: "attempt", Format: "sigma", DataSource: "waf", Technology: "imperva", AttackTechniques: []string{"T1190", "=1+1"},
				Title: "Probe\nof `x`", Body: "title: x\n````\nend\n", Coverage: "covers it", Validation: "validated", PositiveHits: intp(3), BaselineHits: intp(0),
				Variants: []db.DetectionRuleExport{{ID: 2, ParentID: new(int64), Stage: "attempt", Format: "waf_imperva", Title: "v", Body: "block", Validation: "unvalidated"}}},
			{ID: 3, Stage: "success", Format: "sigma", DataSource: "waf", Technology: "imperva", Title: "gap", Body: "title: g\n", Validation: "telemetry_gap"},
		}}
}

func TestDetectionsMarkdownLabelsFencesAndListsGaps(t *testing.T) {
	out := detectionsMarkdown(sampleExport(), "####")
	for _, want := range []string{
		"#### Detections", "Latest run: partial, 2 Sigma rule(s), 1 validated, 1 telemetry gap(s).",
		"validated (attack window 3 hit(s), baseline 0 hit(s))", "`T1190`",
		"**Rule 1, native variant (WAF (Imperva)), not validated**", "- Validation: not validated (native variants are never checked against telemetry)",
		"**Telemetry gaps**", "`````yaml\ntitle: x\n````\nend\n`````\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Probe\nof") {
		t.Errorf("a title kept its line break:\n%s", out)
	}
	// A variant row never claims a hit count or a validation in the text.
	if i := strings.Index(out, "native variant"); strings.Contains(out[i:i+200], "attack window") {
		t.Errorf("a variant shows hit counts:\n%s", out)
	}
}

func TestDetectionsMarkdownWithoutRunOrRules(t *testing.T) {
	if out := detectionsMarkdown(nil, "##"); out != "## Detections\n\nNo detection generated.\n\n" {
		t.Errorf("no run: %q", out)
	}
	e := &db.DetectionExport{Status: "failed", Rules: []db.DetectionRuleExport{}}
	out := detectionsMarkdown(e, "####")
	if !strings.Contains(out, "Latest run: failed") || !strings.Contains(out, "No detection generated.") {
		t.Errorf("failed run without rules: %q", out)
	}
}

func TestFenceAndCodeSpanCannotBeClosedFromInside(t *testing.T) {
	for _, body := range []string{"a", "```", "````\n```", "`\n``\n```\n````\n`````", "x\r\ny"} {
		f := fence("", body)
		lines := strings.Split(strings.TrimRight(f, "\n"), "\n")
		open := lines[0]
		if !strings.HasPrefix(open, "```") || strings.Trim(open, "`") != "" {
			t.Errorf("fence of %q opens with %q", body, open)
		}
		for _, l := range lines[1 : len(lines)-1] {
			if strings.HasPrefix(l, open) {
				t.Errorf("a line of %q can close the fence %q: %q", body, open, l)
			}
		}
		if lines[len(lines)-1] != open {
			t.Errorf("fence of %q closes with %q", body, lines[len(lines)-1])
		}
	}
	for _, in := range []string{"plain", "has `tick`", "``double``", "line\nbreak x", " lead", "`", "<b>bold</b> [x](y)"} {
		span := mdCode(in)
		if strings.ContainsAny(span, "\n\r ") {
			t.Errorf("code span of %q has a line break: %q", in, span)
		}
		bar := span[:len(span)-len(strings.TrimLeft(span, "`"))]
		if !strings.HasSuffix(span, bar) {
			t.Errorf("code span %q is not closed by its opening run", span)
		}
		inner := strings.TrimSuffix(strings.TrimPrefix(span, bar), bar)
		if strings.Contains(strings.ReplaceAll(inner, bar+"`", ""), bar) && len(bar) == 1 {
			t.Errorf("code span %q is closed early by its content", span)
		}
	}
	if got := mdCode(strings.Repeat("a", 1000)); len(got) > 310 {
		t.Errorf("a long title was not cut: %d", len(got))
	}
}

func TestFindingsOutputsWithDetections(t *testing.T) {
	now := time.Date(2026, 11, 4, 9, 30, 0, 0, time.UTC)
	fs := goldenFindings()
	m := map[int64]*db.DetectionExport{7: sampleExport()}

	md := FindingsMarkdown(fs, now, WithDetections(m))
	if strings.Count(md, "#### Detections") != 3 || strings.Count(md, "No detection generated.") != 2 {
		t.Errorf("markdown: %d subsections, %d empty:\n%s", strings.Count(md, "#### Detections"), strings.Count(md, "No detection generated."), md)
	}
	single := SingleFindingMarkdown(fs[0], now, WithDetections(m))
	if !strings.Contains(single, "\n## Detections\n") || !strings.Contains(single, "Latest run: partial") {
		t.Errorf("single:\n%s", single)
	}
	if other := SingleFindingMarkdown(fs[1], now, WithDetections(m)); !strings.Contains(other, "No detection generated.") || strings.Contains(other, "Latest run") {
		t.Errorf("a finding of another run got its detections:\n%s", other)
	}

	raw, err := FindingsCSV(fs, WithDetections(m))
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(raw), "\ufeff"))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 {
		t.Fatalf("rows = %d", len(rows))
	}
	for _, r := range rows {
		if len(r) != 16 {
			t.Errorf("row has %d cells, want 11 + 5: %v", len(r), r)
		}
	}
	// Severity order: high (7), medium (9), none (11).
	if got := strings.Join(rows[1][11:], "|"); !strings.HasPrefix(got, "partial|2|1|1|") || !strings.Contains(got, "T1190") {
		t.Errorf("cells of the finding with a run = %q", got)
	}
	if strings.Contains(rows[1][15], "|=") || strings.HasPrefix(rows[1][15], "=") || strings.Contains(rows[1][15], "=1+1") && !strings.Contains(rows[1][15], "'=1+1") {
		t.Errorf("attack techniques cell is not formula-safe: %q", rows[1][15])
	}
	if got := strings.Join(rows[2][11:], "|"); got != "none|0|0|0|" {
		t.Errorf("cells of a finding without a run = %q", got)
	}

	task := Markdown(Input{Title: "t", GeneratedAt: now, AssetCounts: map[string]int{}, Findings: goldenNodes(),
		Detections: &TaskDetections{Coverage: db.DetectionCoverage{FindingsTotal: 2, WithDetection: 1, WithValidated: 1, TelemetryGaps: 1, RulesTotal: 2, ValidatedRules: 1, TelemetryGapRules: 1},
			ByFinding: map[int64]*db.DetectionExport{}}})
	if !strings.Contains(task, "## Detection coverage\n\n- Findings: **2**") || strings.Count(task, "No detection generated.") != 2 {
		t.Errorf("task report:\n%s", task)
	}
}

func TestStatusLabel(t *testing.T) {
	for status, want := range map[string]string{"pending": "running", "running": "running", "failed": "failed", "stopped": "failed"} {
		if got := (&db.DetectionExport{Status: status}).StatusLabel(); got != want {
			t.Errorf("%s -> %s, want %s", status, got, want)
		}
	}
	if got := (&db.DetectionExport{Status: "completed", Outcome: "telemetry_gap"}).StatusLabel(); got != "telemetry_gap" {
		t.Errorf("completed = %s", got)
	}
	if got := (*db.DetectionExport)(nil).StatusLabel(); got != "none" {
		t.Errorf("nil = %s", got)
	}
}
