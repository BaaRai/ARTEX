// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mkilijanek/artex/db"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.Node
	// Coverage is the coverage ledger; nil leaves the section out. CoverageUnavailable says the
	// ledger could not be loaded: the section then states that instead of being omitted.
	Coverage            *db.CoverageLedger
	CoverageUnavailable bool
	// Detections is the detection data of the task's findings (issue #93); nil leaves detections out of the
	// report, which is the report of a server with the feature off. The findings are matched by Node.FindingID.
	Detections *TaskDetections
}

type findingView struct {
	FindingID int64
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass string `json:"vulnclass"`
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Evidence  struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{n.FindingID, p.VulnClass, p.Name, p.Severity, p.Summary, p.Evidence.PoC}
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Penetration Test Report — %s\n\n", nz(in.Title, "Unnamed task"))
	fmt.Fprintf(&b, "- **Task goal**: %s\n", nz(in.Goal, "(unspecified)"))
	fmt.Fprintf(&b, "- **Generated at**: %s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	// summary
	fmt.Fprintf(&b, "## Summary\n\n")
	fmt.Fprintf(&b, "- Confirmed findings: **%d**\n", len(in.Findings))
	fmt.Fprintf(&b, "- Assets: ")
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")
	if in.Detections != nil {
		b.WriteString(detectionCoverageMarkdown(in.Detections.Coverage))
	}

	// findings
	fmt.Fprintf(&b, "## Findings\n\n")
	if len(in.Findings) == 0 {
		b.WriteString("_No vulnerabilities confirmed this time._\n\n")
	} else {
		fs := make([]findingView, 0, len(in.Findings))
		for _, n := range in.Findings {
			fs = append(fs, parseFinding(n))
		}
		sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].Severity] < sevRank[fs[j].Severity] })
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "Uncategorized")))
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			if f.PoC != "" {
				fmt.Fprintf(&b, "**PoC / Evidence:**\n\n```\n%s\n```\n\n", f.PoC)
			}
			if in.Detections != nil {
				b.WriteString(detectionsMarkdown(in.Detections.ByFinding[f.FindingID], "####"))
			}
		}
	}

	writeCoverage(&b, in)
	return b.String()
}

// maxCoverageLines caps the class lines of the coverage section; the rest is a count line.
const maxCoverageLines = 200

// writeCoverage renders the "Coverage and completeness" section. Class names come out of
// db.NormalizeCoverageClass (no backtick, no line break) and are set in code spans. Only numbers,
// ids, class names and statuses are written; no goal text.
func writeCoverage(b *strings.Builder, in Input) {
	if in.Coverage == nil && !in.CoverageUnavailable {
		return
	}
	b.WriteString("## Coverage and completeness\n\n")
	if in.Coverage == nil {
		b.WriteString("_Status: coverage ledger unavailable. It could not be loaded, so this report says nothing about what was examined._\n\n")
		return
	}
	l := in.Coverage
	fmt.Fprintf(b, "- Run: **%s**. %s\n", l.Completeness, l.Caveat)
	if l.Assets != nil {
		fmt.Fprintf(b, "- Assets tested: %d of %d in scope\n", l.Assets.Tested, l.Assets.Denominator)
	}
	fmt.Fprintf(b, "- Intents left open: %d\n", l.Intents.LeftOpen)
	if l.UnclassifiedGoals > 0 {
		fmt.Fprintf(b, "- Goals without a risk class: %d (no class obligation)\n", l.UnclassifiedGoals)
	}
	b.WriteString("\n")
	if len(l.Classes) == 0 {
		b.WriteString("_No risk classes are recorded for this task._\n\n")
		return
	}
	for i, c := range l.Classes {
		if i == maxCoverageLines {
			fmt.Fprintf(b, "- ... and %d more\n", len(l.Classes)-maxCoverageLines)
			break
		}
		switch c.Status {
		case db.CoverageFindingReported:
			fmt.Fprintf(b, "- `%s`: finding reported (%d confirmed)\n", c.Class, c.Findings)
		case db.CoverageGoalMet:
			fmt.Fprintf(b, "- `%s`: goal met (judged by the agent)%s\n", c.Class, evidenceNote(c.EvidenceIDs))
		default:
			fmt.Fprintf(b, "- `%s`: not examined: no finding does not mean no issue\n", c.Class)
		}
	}
	b.WriteString("\n")
}

func evidenceNote(ids []int64) string {
	if len(ids) == 0 {
		return ""
	}
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		parts = append(parts, fmt.Sprint(id))
	}
	return ", evidence nodes " + strings.Join(parts, ", ")
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
