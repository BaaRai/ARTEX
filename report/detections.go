package report

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mkilijanek/artex/db"
)

// Detections in reports and exports (issue #93, specification 5.5).
//
// Every function here works on db.DetectionExport values the caller read; nothing in this package reads the
// database. With no detection data passed the output of every report function is what it was before the feature
// existed (TestOutputWithoutDetectionDataIsUnchanged): the callers pass data only when the feature is switched on.
//
// What a report carries: the latest run of a finding and its rules (stage, format, data source, technology, ATT&CK
// techniques, title, coverage text, validation with the hit counts, the body), and the telemetry gaps. It never
// carries validation_detail, so no telemetry sample row reaches a report or an export (point 3 of the issue: counts
// and the rule only; samples stay in the application). Rule titles, bodies and coverage are model-written text and
// are treated as untrusted: bodies sit in a code fence that no backtick run inside them can close, one-line fields
// are code spans, and CSV cells go through the writer's formula guard.

// Option adds detection data to a report function.
type Option func(*options)

type options struct {
	detections map[int64]*db.DetectionExport
	enabled    bool
}

// WithDetections passes the detections of the findings, keyed by finding id. The map may be empty (the feature is
// on and no finding has a run): every finding then reads "No detection generated" and the CSV has its columns.
func WithDetections(byFinding map[int64]*db.DetectionExport) Option {
	return func(o *options) { o.detections, o.enabled = byFinding, true }
}

func applyOptions(opts []Option) options {
	var o options
	for _, f := range opts {
		f(&o)
	}
	return o
}

// TaskDetections is what the task report needs: the coverage line of the task and the detections of its findings.
type TaskDetections struct {
	Coverage  db.DetectionCoverage
	ByFinding map[int64]*db.DetectionExport
}

// noDetectionText is the sentence of a finding without a run (acceptance of issue #93).
const noDetectionText = "No detection generated."

// detectionCoverageMarkdown is the coverage summary at the top of the task report.
func detectionCoverageMarkdown(c db.DetectionCoverage) string {
	var b strings.Builder
	b.WriteString("## Detection coverage\n\n")
	fmt.Fprintf(&b, "- Findings: **%d**\n", c.FindingsTotal)
	fmt.Fprintf(&b, "- Findings with a detection run: %d\n", c.WithDetection)
	fmt.Fprintf(&b, "- Findings with at least one validated rule: %d\n", c.WithValidated)
	fmt.Fprintf(&b, "- Findings with a telemetry gap: %d\n", c.TelemetryGaps)
	fmt.Fprintf(&b, "- Detection runs in progress: %d\n", c.Running)
	fmt.Fprintf(&b, "- Sigma rules in the latest runs: %d (%d validated, %d telemetry gap)\n", c.RulesTotal, c.ValidatedRules, c.TelemetryGapRules)
	b.WriteString("\nNative variants (WAF, Suricata, YARA) are not counted: they are never validated against telemetry.\n\n")
	return b.String()
}

// detectionsMarkdown renders the "Detections" subsection of one finding. heading is the Markdown heading prefix
// ("####" below a "###" finding, "##" in a single-finding file).
func detectionsMarkdown(e *db.DetectionExport, heading string) string {
	var b strings.Builder
	b.WriteString(heading + " Detections\n\n")
	if e == nil {
		b.WriteString(noDetectionText + "\n\n")
		return b.String()
	}
	c := e.Counts()
	fmt.Fprintf(&b, "Latest run: %s", e.StatusLabel())
	fmt.Fprintf(&b, ", %d Sigma rule(s), %d validated, %d telemetry gap(s).\n\n", c.RulesTotal, c.Validated, c.TelemetryGap)
	if len(e.Rules) == 0 {
		b.WriteString(noDetectionText + "\n\n")
		return b.String()
	}
	var gaps []db.DetectionRuleExport
	for i, r := range e.Rules {
		writeRuleMarkdown(&b, fmt.Sprintf("Rule %d", i+1), r)
		for _, v := range r.Variants {
			writeRuleMarkdown(&b, fmt.Sprintf("Rule %d, native variant", i+1), v)
		}
		if r.Validation == "telemetry_gap" {
			gaps = append(gaps, r)
		}
	}
	if len(gaps) > 0 {
		b.WriteString("**Telemetry gaps** (the attack happened, but no log source saw it):\n\n")
		for _, g := range gaps {
			fmt.Fprintf(&b, "- stage %s, data source %s, technology %s: %s\n", mdCode(g.Stage), mdCode(nz(g.DataSource, "(none)")),
				mdCode(nz(g.Technology, "(none)")), mdCode(nz(g.Title, "(untitled)")))
		}
		b.WriteString("\n")
	}
	return b.String()
}

var formatNames = map[string]string{
	"sigma": "Sigma", "kql": "KQL", "suricata": "Suricata", "waf_imperva": "WAF (Imperva)", "waf_f5": "WAF (F5)", "yara": "YARA",
}

var fenceLanguages = map[string]string{"sigma": "yaml", "kql": "kusto"}

var validationLabels = map[string]string{
	"unvalidated": "not validated", "validated": "validated", "noisy": "noisy", "no_hit": "no hit in the attack window",
	"telemetry_gap": "telemetry gap", "syntax_error": "rejected by the server check", "inconclusive": "inconclusive",
}

func writeRuleMarkdown(b *strings.Builder, label string, r db.DetectionRuleExport) {
	format := formatNames[r.Format]
	if format == "" {
		format = mdCode(r.Format)
	}
	if r.NativeVariant() {
		// A native variant is model-written text no compiler checked: say so next to it, whatever the row holds.
		fmt.Fprintf(b, "**%s (%s), not validated**: %s\n\n", label, format, mdCode(nz(r.Title, "(untitled)")))
		b.WriteString("- Validation: not validated (native variants are never checked against telemetry)\n")
	} else {
		fmt.Fprintf(b, "**%s (%s)**: %s\n\n", label, format, mdCode(nz(r.Title, "(untitled)")))
		fmt.Fprintf(b, "- Stage: %s\n", mdCode(r.Stage))
		fmt.Fprintf(b, "- Data source: %s; technology: %s\n", mdCode(nz(r.DataSource, "(none)")), mdCode(nz(r.Technology, "(none)")))
		fmt.Fprintf(b, "- Validation: %s", validationText(r))
		b.WriteString("\n")
		if len(r.AttackTechniques) > 0 {
			ts := make([]string, 0, len(r.AttackTechniques))
			for _, t := range r.AttackTechniques {
				ts = append(ts, mdCode(t))
			}
			fmt.Fprintf(b, "- ATT&CK: %s\n", strings.Join(ts, ", "))
		}
		if strings.TrimSpace(r.Coverage) != "" {
			fmt.Fprintf(b, "- Coverage: %s\n", mdCode(r.Coverage))
		}
	}
	b.WriteString("\n")
	b.WriteString(fence(fenceLanguages[r.Format], r.Body))
	b.WriteString("\n")
}

func validationText(r db.DetectionRuleExport) string {
	label := validationLabels[r.Validation]
	if label == "" {
		label = mdCode(r.Validation)
	}
	if r.PositiveHits == nil && r.BaselineHits == nil {
		return label
	}
	var parts []string
	if r.PositiveHits != nil {
		parts = append(parts, fmt.Sprintf("attack window %d hit(s)", *r.PositiveHits))
	}
	if r.BaselineHits != nil {
		parts = append(parts, fmt.Sprintf("baseline %d hit(s)", *r.BaselineHits))
	}
	return label + " (" + strings.Join(parts, ", ") + ")"
}

// fence puts text in a code fence that nothing inside the text can close: it is longer than the longest run of
// backticks in the text (and than three). lang is one of the fixed names of fenceLanguages, never model text.
func fence(lang, text string) string {
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	n := 3
	run := 0
	for _, r := range text {
		if r == '`' {
			run++
			if run >= n {
				n = run + 1
			}
		} else {
			run = 0
		}
	}
	bar := strings.Repeat("`", n)
	return bar + lang + "\n" + strings.TrimRight(text, "\n") + "\n" + bar + "\n"
}

// mdCode renders untrusted one-line text as a code span: line breaks and control characters become spaces, the
// text is cut at 300 characters, and the delimiter is longer than any backtick run inside it. Markdown and HTML
// inside a code span are not interpreted.
func mdCode(s string) string {
	s = oneLine(s, 300)
	n := 1
	run := 0
	for _, r := range s {
		if r == '`' {
			run++
			if run >= n {
				n = run + 1
			}
		} else {
			run = 0
		}
	}
	bar := strings.Repeat("`", n)
	if n > 1 || strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") || strings.HasPrefix(s, " ") || strings.HasSuffix(s, " ") {
		return bar + " " + s + " " + bar
	}
	return bar + s + bar
}

func oneLine(s string, max int) string {
	var b strings.Builder
	space := false
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) || r == ' ' || r == ' ' || r == utf8.RuneError {
			space = true
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		if n++; n > max {
			b.WriteString("...")
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// detectionCSVColumns are the headers appended to the findings CSV when detection data is passed, in the title
// case of the other headers.
var detectionCSVColumns = []string{"Detection Status", "Detection Rules Total", "Detection Validated", "Detection Telemetry Gaps", "Attack Techniques"}

// detectionCSVCells are the five cells of one finding. Counts are those of the latest run's Sigma rules.
func detectionCSVCells(e *db.DetectionExport) []Cell {
	if e == nil {
		return []Cell{Str("none"), Int(0), Int(0), Int(0), Str("")}
	}
	c := e.Counts()
	return []Cell{Str(e.StatusLabel()), Int(int64(c.RulesTotal)), Int(int64(c.Validated)), Int(int64(c.TelemetryGap)), List(c.Techniques)}
}
