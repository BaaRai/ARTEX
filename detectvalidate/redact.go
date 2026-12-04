package detectvalidate

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// Limits of returned telemetry. Rows are lab telemetry: they can hold credentials, tokens and personal data, and
// whatever is stored in validation_detail travels to the database, exports, reports and task archives. So the
// default stores no rows at all (counts only, the owner's decision of 2026-11-20); rows exist only when the
// operator sets a sample size, and then they are capped and redacted here before anything keeps them.
const (
	MaxQueryRows        = 100 // rows read from one query response
	MaxCellChars        = 256 // characters kept of one cell
	MaxSampleRowsHard   = 5   // the largest sample size an operator can configure
	MaxSampleCols       = 20  // columns kept per sample row
	redactedCell        = "[redacted]"
	redactedColumnToken = "[redacted:column]"
)

// sensitiveColumn matches column names whose values are never kept.
var sensitiveColumn = regexp.MustCompile(`(?i)(pass(word|wd)?|pwd|secret|token|authori[sz]ation|cookie|api[-_]?key|credential|private[-_]?key|session(id)?|bearer)`)

var redactions = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`), "$1 " + redactedCell},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`), redactedCell},
	{regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api[-_]?key|access[-_]?key|authorization|session(?:id)?|sig)\s*[=:]\s*[^\s&;,"']+`), "$1=" + redactedCell},
	{regexp.MustCompile(`(?i)\b(set-cookie|cookie)\s*:\s*[^\r\n]+`), "$1: " + redactedCell},
	{regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`), redactedCell},
	{regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`), redactedCell},
	{regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`), "[redacted:email]"},
	{regexp.MustCompile(`\b[A-Fa-f0-9]{32,}\b`), redactedCell},
	{regexp.MustCompile(`\b[A-Za-z0-9+/_-]{40,}={0,2}`), redactedCell},
}

// RedactCell redacts obvious secrets in one cell and truncates it to MaxCellChars characters. It is a best-effort
// pass: it does not make a stored row safe to publish.
func RedactCell(s string) string {
	for _, r := range redactions {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	if utf8.RuneCountInString(s) > MaxCellChars {
		s = string([]rune(s)[:MaxCellChars]) + "...[truncated]"
	}
	return strings.ToValidUTF8(s, "?")
}

// SampleRows caps and redacts rows: at most n rows (never more than MaxSampleRowsHard), every cell through
// RedactCell, and every cell of a sensitively named column replaced outright. n <= 0 returns nil: counts only.
func SampleRows(cols []string, rows [][]any, n int) [][]string {
	if n <= 0 {
		return nil
	}
	if n > MaxSampleRowsHard {
		n = MaxSampleRowsHard
	}
	if len(rows) < n {
		n = len(rows)
	}
	out := make([][]string, 0, n)
	for _, row := range rows[:n] {
		if len(row) > MaxSampleCols {
			row = row[:MaxSampleCols]
		}
		cells := make([]string, len(row))
		for i, v := range row {
			if i < len(cols) && sensitiveColumn.MatchString(cols[i]) {
				cells[i] = redactedColumnToken
				continue
			}
			cells[i] = RedactCell(cellString(v))
		}
		out = append(out, cells)
	}
	return out
}
