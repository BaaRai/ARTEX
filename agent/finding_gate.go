package agent

import "strings"

// Finding severity gate (operator rule, 2026-12-30): a 200 OK is not a
// vulnerability. Agents tagged SPA-shell responses as critical admin access
// because they never read the body. This gate runs inside report_finding
// before the finding is recorded, globally for every agent and task:
//
//   - The caller must classify what actually came back (real data, SPA shell,
//     login page, soft-404/403 error page, catch-all shell, redirect, JSON
//     API data, command output) and state the baseline comparison (random
//     nonexistent path + no-auth/no-header request) and how the proof
//     response differs from it.
//   - critical/high requires concrete proof: actual PII/confidential data in
//     the response, a proven auth bypass (authenticated data/action without
//     credentials), RCE with output, or SQLi data extraction — plus a
//     verbatim proof quote present in the evidence and a stated baseline
//     difference. Anything missing auto-downgrades to medium with a reason.
//   - Shell/login/error-page/catch-all/redirect responses are capped:
//     a public admin login page is medium at most (exposure, not bypass);
//     SPA shell / soft error / catch-all / redirect is low at most.
//   - Header/hygiene issues (missing CSP/HSTS, version disclosure) are low
//     at most without concrete data proof.
//
// The gate never rejects a finding outright: it records it at the severity
// the evidence actually supports, with the reason appended to the evidence,
// so a later verified proof (update_finding_report POE>=3 + verbatim quotes
// from bound traffic) can raise it again through the normal path.

// FindingGateInput is the proof declaration report_finding collects.
type FindingGateInput struct {
	Severity               string
	ResponseClassification string // real_data|json_api_data|command_output|spa_shell|login_page|soft_error|catch_all|redirect|other
	ProofType              string // pii_data|auth_bypass|rce|sqli_extraction|data_exposure|config_exposure|none
	ProofQuote             string // verbatim line from the proof response body
	BaselineDifference     string // how proof differs from random-path + no-auth baseline
	Evidence               string
	Name                   string
	Summary                string
	VulnClass              string
}

// FindingGateResult is the severity the evidence supports.
type FindingGateResult struct {
	Severity   string
	Downgraded bool
	Reason     string
}

var severityRank = map[string]int{
	"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4,
}

func capSeverity(sev, cap string) string {
	if severityRank[sev] > severityRank[cap] {
		return cap
	}
	return sev
}

// concreteProofTypes are the only proof kinds that can carry high/critical.
var concreteProofTypes = map[string]bool{
	"pii_data": true, "auth_bypass": true, "rce": true,
	"sqli_extraction": true, "data_exposure": true,
}

// realDataClassifications are response kinds that can carry high/critical.
var realDataClassifications = map[string]bool{
	"real_data": true, "json_api_data": true, "command_output": true,
}

// classificationCap caps severity by what actually came back, regardless of
// the declared proof type: a shell is a shell even if labelled a bypass.
func classificationCap(class string) (string, bool) {
	switch class {
	case "login_page":
		return "medium", true // public admin login = exposure, not bypass
	case "spa_shell", "soft_error", "catch_all", "redirect":
		return "low", true
	}
	return "", false
}

var hygieneMarkers = []string{
	"missing header", "header missing", "csp", "content-security-policy",
	"hsts", "x-frame-options", "x-content-type-options", "version disclosure",
	"banner disclosure", "ocsp", "cookie flag", "httponly", "samesite",
}

func looksLikeHygiene(in FindingGateInput) bool {
	hay := strings.ToLower(in.Name + " " + in.Summary + " " + in.VulnClass)
	for _, m := range hygieneMarkers {
		if strings.Contains(hay, m) {
			return true
		}
	}
	return false
}

// ApplyFindingSeverityGate returns the severity the declared evidence
// supports. It is pure and total: unknown severities pass through unchanged
// (validation elsewhere rejects them), everything else is capped as above.
func ApplyFindingSeverityGate(in FindingGateInput) FindingGateResult {
	sev := strings.ToLower(strings.TrimSpace(in.Severity))
	if _, ok := severityRank[sev]; !ok {
		return FindingGateResult{Severity: in.Severity}
	}
	class := strings.ToLower(strings.TrimSpace(in.ResponseClassification))
	proof := strings.ToLower(strings.TrimSpace(in.ProofType))

	capTo := func(cap, reason string) FindingGateResult {
		capped := capSeverity(sev, cap)
		if capped == sev {
			return FindingGateResult{Severity: sev}
		}
		return FindingGateResult{Severity: capped, Downgraded: true, Reason: reason}
	}

	// What came back decides the ceiling first.
	if cap, ok := classificationCap(class); ok {
		return capTo(cap, "response classified as "+class+": a shell/login/error page is exposure at most, not a bypass; high/critical needs authenticated data or action proven against a no-auth baseline")
	}
	// Hygiene issues never carry high/critical on their own.
	if looksLikeHygiene(in) && !concreteProofTypes[proof] {
		return capTo("low", "header/hygiene issue without concrete data proof: capped at low")
	}
	if severityRank[sev] < severityRank["high"] {
		return FindingGateResult{Severity: sev}
	}
	// high/critical from here: every proof element is mandatory.
	if !concreteProofTypes[proof] {
		return capTo("medium", "high/critical requires concrete proof (pii_data, auth_bypass, rce, sqli_extraction or data_exposure in the response); declared proof_type="+emptyAs(proof, "none"))
	}
	if !realDataClassifications[class] {
		return capTo("medium", "high/critical requires the response body to be real data (real_data, json_api_data or command_output); declared response_classification="+emptyAs(class, "missing")+" — read the body and classify it, a 200 OK alone proves nothing")
	}
	quote := normalizeGateText(in.ProofQuote)
	if len([]rune(quote)) < 8 {
		return capTo("medium", "high/critical requires proof_quote: a verbatim line from the proof response body showing the data/bypass")
	}
	if !strings.Contains(normalizeGateText(in.Evidence), quote) {
		return capTo("medium", "proof_quote does not appear verbatim in the evidence; quote the actual response body, not a paraphrase")
	}
	if len(strings.TrimSpace(in.BaselineDifference)) < 8 {
		return capTo("medium", "high/critical requires baseline_difference: how the proof response differs from a random nonexistent path and from the no-auth/no-header request; identical responses mean no bypass and no exposure")
	}
	return FindingGateResult{Severity: sev}
}

func emptyAs(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func normalizeGateText(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
