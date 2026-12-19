package report

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// Quality is the proof-strength descriptor of one finding: how far exploitation
// actually reached (PoE), whether the claim was machine-verified, what was tried
// and did not work, why the conclusion still holds, and how many traffic
// exchanges are bound to it as evidence.
//
// The task report and the findings exports render it through the same helpers so
// one finding never says two different things in two deliverables. Deliberate
// design rule: an honest gap (unverified, zero bound traffic, unreported) is
// printed, never silently dropped — a report that hides its own weakness is
// worth less than one that states it.
type Quality struct {
	PoE                   int
	Verification          string
	VerificationNote      string
	ConfidenceRationale   string
	Counterevidence       string
	TrafficCount          int
	RecordID              int64  // standalone findings-table id; 0 = no row
	Report                string // reporter-written detailed report body (Markdown)
	EvidenceVersion       int64  // version of the evidence bound to the row
	ReportEvidenceVersion int64  // evidence version the stored report was written against

	// Missing marks a finding node with no standalone findings row at all: no
	// PoE level, no verification state and no traffic binding was ever recorded.
	// It is distinct from a row that exists and says unverified.
	Missing bool

	// Unavailable marks a lookup that could not be read at all (the row map is
	// nil, i.e. the query failed). It is deliberately a third state: a failed
	// lookup is not evidence about the finding, so it must never be rendered as
	// "no finding record" and never as "unverified".
	Unavailable bool
}

// ReportStale reports whether the stored report predates the evidence it
// describes. Both surfaces ask this one function, so the task report and the
// findings export cannot disagree about the same report.
func (q Quality) ReportStale() bool {
	return reportStale(q.Report, q.EvidenceVersion, q.ReportEvidenceVersion)
}

// reportStale is the predicate behind ReportStale, taking the raw row fields so
// callers holding a db.DBFinding (the export path) ask the same question.
func reportStale(report string, evidenceVersion, reportEvidenceVersion int64) bool {
	return report != "" && evidenceVersion != reportEvidenceVersion
}

// qualityFromRows builds a Quality from the report's single quality lookup,
// keyed by finding node id. A nil map means the lookup itself failed
// (unavailable); an empty map means the task genuinely has no standalone rows.
func qualityFromRows(nodeID int64, rows map[int64]db.FindingQuality) Quality {
	if rows == nil {
		return Quality{Unavailable: true}
	}
	q, ok := rows[nodeID]
	if !ok {
		return Quality{Missing: true}
	}
	return Quality{
		PoE:                   q.PoeLevel,
		Verification:          q.VerificationStatus,
		VerificationNote:      q.VerificationNote,
		ConfidenceRationale:   q.ConfidenceRationale,
		Counterevidence:       q.Counterevidence,
		TrafficCount:          q.TrafficCount,
		RecordID:              q.ID,
		Report:                q.Report,
		EvidenceVersion:       q.EvidenceVersion,
		ReportEvidenceVersion: q.ReportEvidenceVersion,
	}
}

// qualityFromDBFinding builds a Quality from a standalone findings row.
func qualityFromDBFinding(f *db.DBFinding) Quality {
	return Quality{
		PoE:                   f.PoELevel,
		Verification:          f.VerificationStatus,
		VerificationNote:      f.VerificationNote,
		ConfidenceRationale:   f.ConfidenceRationale,
		Counterevidence:       f.Counterevidence,
		TrafficCount:          f.TrafficCount,
		RecordID:              f.ID,
		Report:                f.Report,
		EvidenceVersion:       f.EvidenceVersion,
		ReportEvidenceVersion: f.ReportEvidenceVersion,
	}
}

// Keep the explanation alongside the verification result, ahead of any long
// evidence block. The traffic section, when present, supplies its own count.
func writeAssessment(b *strings.Builder, q Quality, evidence, level string, showCount bool) {
	fmt.Fprintf(b, "%s Verification and confidence\n\n", level)
	b.WriteString(qualityBullets(q, showCount))
	b.WriteString(qualityNarrative(q))
	if strings.TrimSpace(evidence) != "" {
		fmt.Fprintf(b, "%s Evidence\n\n%s\n", level, fencedBlock(evidence))
	}
}

// qualityBullets renders the proof-strength bullets (record id, PoE level,
// verification state, bound evidence count, verification note). A separate
// traffic section can supply the count. Missing and unreadable records have
// no known proof level or traffic count.
func qualityBullets(q Quality, showCount bool) string {
	var b strings.Builder
	// A failed lookup is not an absence: say the fields could not be read, and say
	// nothing else. A DB error must never turn into a claim about the finding.
	if q.Unavailable {
		b.WriteString("- **Verification**: unknown (quality lookup failed — proof strength unavailable)\n\n")
		return b.String()
	}
	if q.Missing {
		b.WriteString("- **Verification**: not assessed (no finding record — quality fields unavailable)\n\n")
		return b.String()
	}
	if q.RecordID > 0 {
		fmt.Fprintf(&b, "- **Finding record**: #%d\n", q.RecordID)
	}
	fmt.Fprintf(&b, "- **Verification**: %s\n", verificationLabel(q.Verification))
	fmt.Fprintf(&b, "- **PoE level**: %d\n", q.PoE)
	if showCount {
		if q.TrafficCount > 0 {
			fmt.Fprintf(&b, "- **Proof**: %d bound traffic exchange(s)\n", q.TrafficCount)
		} else {
			b.WriteString("- **Proof**: no bound traffic evidence\n")
		}
	}
	if note := oneLine(q.VerificationNote); note != "" {
		fmt.Fprintf(&b, "- **Verification note**: %s\n", note)
	}
	b.WriteString("\n")
	return b.String()
}

// qualityNarrative renders the two prose attestations, each only when it was
// actually written — an absent one produces no heading at all, so a reader can
// never mistake an empty field for an empty claim.
func qualityNarrative(q Quality) string {
	if q.Missing || q.Unavailable {
		return ""
	}
	var b strings.Builder
	if strings.TrimSpace(q.ConfidenceRationale) != "" {
		fmt.Fprintf(&b, "**Confidence rationale**:\n\n%s\n\n", q.ConfidenceRationale)
	}
	if strings.TrimSpace(q.Counterevidence) != "" {
		fmt.Fprintf(&b, "**Counterevidence**:\n\n%s\n\n", q.Counterevidence)
	}
	return b.String()
}

// staleReportNotice is the one warning both surfaces print when the evidence moved
// after the report was written. The task report and the findings export both call
// it, so the two deliverables can never drift on the same claim. It sits next to
// Quality.ReportStale so the predicate and its wording stay together.
func staleReportNotice(stale bool) string {
	if !stale {
		return ""
	}
	return "> **Outdated report** — The evidence has changed; the detailed report needs updating.\n\n"
}

// Only fold a redundant opening title. A different heading, internal headings,
// code samples, and the rest of the author's Markdown pass through unchanged.
func reportBody(body, name, severity string) string {
	first, rest, _ := strings.Cut(strings.TrimLeft(body, "\r\n"), "\n")
	title := strings.TrimSuffix(first, "\r")
	if title == "# "+name || title == "# "+findingHeading(severity, name) {
		return strings.TrimLeft(rest, "\r\n")
	}
	return body
}

// reportMaxReportBytes caps the detailed report inlined into the task report, so
// one finding cannot dominate a document that also has to list every other one.
const reportMaxReportBytes = 8 << 10

// detailedReport caps the detail embedded in a task report.
func detailedReport(body, heading string) string {
	return embeddedReport(body, heading, reportMaxReportBytes)
}

// detailedReportFull leaves the standalone document's Markdown intact.
func detailedReportFull(body, heading string) string {
	if strings.TrimSpace(body) == "" {
		return ""
	}
	return heading + "\n\n" + strings.Trim(body, "\r\n") + "\n\n"
}

// embeddedReport isolates the body from later findings and coverage sections.
// The combined findings export uses limit 0 to retain the full report.
func embeddedReport(body, heading string, limit int) string {
	if strings.TrimSpace(body) == "" {
		return ""
	}
	s := strings.Trim(body, "\r\n")
	notice := ""
	if limit > 0 && len(s) > limit {
		s = s[:limit]
		for len(s) > 0 && !utf8.ValidString(s) {
			s = s[:len(s)-1] // never split a rune
		}
		s = strings.TrimRight(s, " \t\r\n")
		notice = fmt.Sprintf("_Detailed report truncated at %d KiB; read the full text from the finding record._\n\n", limit>>10)
	}
	// A fence may already be open in the original, even without a cut.
	if fence := unclosedFence(s); fence != "" {
		s += "\n" + fence
	}
	return heading + "\n\n" + s + "\n\n" + notice
}

var (
	listMarker    = regexp.MustCompile(`^([-+*]|[0-9]{1,9}[.)])( +|$)`)
	thematicBreak = regexp.MustCompile(`^((-[ \t]*){3,}|(\*[ \t]*){3,}|(_[ \t]*){3,})$`)
	rawHTMLStart  = regexp.MustCompile(`(?i)^<(pre|script|style|textarea)([ \t>]|$)`)
)

// Only a top-level block can extend into the next finding. In particular,
// the indented closer of "- ~~~text" must not become a new opening fence.
type fenceContext struct {
	listIndent int
	paragraph  bool
	htmlEnd    string
}

func (c *fenceContext) skip(line string, indent int) bool {
	if c.htmlEnd != "" {
		if strings.Contains(strings.ToLower(line), c.htmlEnd) {
			c.htmlEnd = ""
		}
		return true
	}
	if strings.Trim(line, " \t") == "" {
		c.paragraph = false
		return true
	}
	if c.listIndent > 0 && indent >= c.listIndent {
		c.paragraph = isParagraphLine(line)
		return true
	}
	if indent > 3 {
		return true
	}
	if thematicBreak.MatchString(line) {
		c.listIndent = 0
		return true
	}
	if marker := listMarker.FindStringSubmatch(line); marker != nil {
		padding := len(marker[2])
		if padding == 0 || padding > 4 {
			padding = 1
		}
		c.listIndent = indent + len(marker[1]) + padding
		c.paragraph = isParagraphLine(line[len(marker[0]):])
		return true
	}
	// A list paragraph may continue without indentation until a blank
	// line or another block interrupts it.
	if c.listIndent > 0 && c.paragraph && isParagraphLine(line) {
		return true
	}
	c.listIndent = 0
	if strings.HasPrefix(line, "<!--") {
		c.htmlEnd = "-->"
	} else if tag := rawHTMLStart.FindStringSubmatch(line); tag != nil {
		c.htmlEnd = "</" + strings.ToLower(tag[1]) + ">"
	}
	if c.htmlEnd != "" && strings.Contains(strings.ToLower(line), c.htmlEnd) {
		c.htmlEnd = ""
	}
	return c.htmlEnd != ""
}

func isParagraphLine(line string) bool {
	return line != "" && !strings.ContainsAny(line[:1], "#><") &&
		!strings.HasPrefix(line, "```") && !strings.HasPrefix(line, "~~~")
}

// unclosedFence returns the delimiter of a top-level fence still open at EOF.
// Shorter runs, the other fence character, and closing runs followed by text
// are code content, not closing fences (CommonMark §4.5).
func unclosedFence(s string) string {
	if !strings.Contains(s, "```") && !strings.Contains(s, "~~~") {
		return ""
	}
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
	fence := ""
	var context fenceContext
	for line := range strings.SplitSeq(s, "\n") {
		indent := 0
		for indent < len(line) && indent < 4 && line[indent] == ' ' {
			indent++
		}
		line = line[indent:]
		if fence == "" && context.skip(line, indent) {
			continue
		}
		if indent > 3 || len(line) < 3 || (line[0] != '`' && line[0] != '~') {
			continue
		}
		n := 1
		for n < len(line) && line[n] == line[0] {
			n++
		}
		if n < 3 {
			continue
		}
		tail := line[n:]
		if fence == "" {
			// A backtick in the info string makes this an ordinary text line.
			if line[0] == '`' && strings.ContainsRune(tail, '`') {
				continue
			}
			fence = line[:n]
		} else if line[0] == fence[0] && n >= len(fence) && strings.Trim(tail, " \t") == "" {
			fence = ""
		}
	}
	return fence
}

// verificationLabel renders a verification state for a human-readable document.
// The five labels match the ones the web UI already shows for the same values; an
// unrecognised value is printed verbatim instead of hidden, so a new state can
// never silently disappear from a report.
func verificationLabel(s string) string {
	switch s {
	case "", db.VerificationUnverified:
		return "Unverified"
	case db.VerificationVerified:
		return "Verified"
	case db.VerificationBlocked:
		return "Blocked"
	case db.VerificationNotAssessed:
		return "Not assessed"
	case db.VerificationFalsePositive:
		return "False positive"
	}
	return s
}

// oneLine collapses a note onto a single line so it can sit inside a bullet.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
