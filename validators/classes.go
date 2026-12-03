package validators

import (
	"context"
	"regexp"
	"strings"
)

// MatchClass maps the free-text vulnclass labels the planner writes onto
// findings onto the five canonical probe classes (onda 2.4). It is the single
// source of truth shared by the confirmed-gate (db) and the retest pre-check
// (server): a label outside the top-N simply has no deterministic verifier,
// so those findings fall through to the LLM risk-gate as before.
//
// Matching is case-insensitive over normalized labels; short acronyms use word
// boundaries so "CSRF" or "IDOR" never alias into another class.
var classPatterns = []struct {
	canonical string
	re        *regexp.Regexp
}{
	{"sqli", regexp.MustCompile(`(?i)\bsql[- ]?injection\b|\bsqli\b`)},
	{"xss", regexp.MustCompile(`(?i)\bxss\b|cross[- ]site scripting`)},
	{"ssti", regexp.MustCompile(`(?i)\bssti\b|template injection`)},
	{"traversal", regexp.MustCompile(`(?i)\btraversal\b|\blfi\b|local file inclusion`)},
	{"ssrf", regexp.MustCompile(`(?i)\bssrf\b`)},
}

func MatchClass(vulnclassText string) (canonical string, ok bool) {
	label := strings.ToLower(strings.TrimSpace(vulnclassText))
	if label == "" {
		return "", false
	}
	for _, cp := range classPatterns {
		if cp.re.MatchString(label) {
			return cp.canonical, true
		}
	}
	return "", false
}

// ForClass hands out the probe function for a canonical class, or nil outside
// the top-N. Callers branch on nil without importing each class separately.
func ForClass(canonical string) func(context.Context, Client, Snapshot) ProbeResult {
	switch canonical {
	case "sqli":
		return ValidateSQLi
	case "xss":
		return ValidateXSS
	case "ssti":
		return ValidateSSTI
	case "traversal":
		return ValidateTraversal
	case "ssrf":
		return ValidateSSRF
	default:
		return nil
	}
}
