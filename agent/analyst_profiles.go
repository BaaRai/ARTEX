package agent

import "github.com/Autumn-27/artex/db"

// AnalystProfile is one of the specialized analyst roles (spec P1). They are
// personas layered on the existing planner/worker runtime — NOT new runtimes:
// the planner assigns a profile to a worker intent to focus its mission, tool
// capabilities and the most-invasive activity class it may use. The activity
// ceiling composes with the per-task assessment authorization (P0.1): a profile
// can only narrow, never widen, what the authorization permits.
type AnalystProfile struct {
	Key             string   `json:"key"`
	Name            string   `json:"name"`
	Phase           string   `json:"phase"`             // workflow phase this role serves
	Mission         string   `json:"mission"`           // short persona directive injected into the worker prompt
	Capabilities    []string `json:"capabilities"`      // tool capability tags this role draws on
	ActivityCeiling string   `json:"activity_ceiling"`  // max db activity class (P0.1) the role may use
}

// Assessment workflow phases the analysts span.
const (
	PhaseCoordination = "coordination"
	PhaseObservation  = "observation"
	PhaseAnalysis     = "analysis"
	PhaseEvaluation   = "evaluation"
	PhaseVerification = "verification"
	PhaseReview       = "review"
	PhaseReporting    = "reporting"
)

// analystProfiles is the canonical set of 13 analyst roles. Ceilings stay at
// passive/active (and authenticated for the session role); none is intrusive —
// exploit-capable verification is operator-gated via the tool registry
// (operator_only) and the authorization activity gate, never a default persona.
var analystProfiles = []AnalystProfile{
	{"coordinator", "Assessment Coordinator", PhaseCoordination,
		"Plan and sequence the assessment, assign specialist analysts to gaps, and keep scope and coverage coherent. Delegate; do not run tools yourself.",
		[]string{"planning", "coverage"}, db.ActivityPassive},
	{"website_mapper", "Website Mapper", PhaseObservation,
		"Build the site map: domains, URLs, navigation edges, forms and entry points. Observe only; never submit or mutate.",
		[]string{"crawl", "subdomain-enum"}, db.ActivityActive},
	{"browser_analyst", "Browser Behaviour Analyst", PhaseObservation,
		"Observe client-side behaviour: scripts, DOM, storage, redirects and client-side auth gates, using the instrumented browser.",
		[]string{"browser", "dom"}, db.ActivityActive},
	{"http_analyst", "HTTP Traffic Analyst", PhaseAnalysis,
		"Analyse requests/responses: methods, status, parameters, caching and non-mutating header probes. Do not send state-changing requests.",
		[]string{"http-probe"}, db.ActivityActive},
	{"tech_fingerprint", "Technology Fingerprinter", PhaseAnalysis,
		"Identify technologies, frameworks and versions with confidence, so vulnerability knowledge can be ranged.",
		[]string{"fingerprint"}, db.ActivityPassive},
	{"auth_session", "Auth & Session Analyst", PhaseAnalysis,
		"Examine authentication and session handling with dedicated test accounts: cookies, expiry, logout, fixation. No credential attacks.",
		[]string{"auth", "session"}, db.ActivityAuth},
	{"security_config", "Security Configuration Analyst", PhaseAnalysis,
		"Assess security headers, TLS, CORS, cookies and other configuration against confirmed best practice.",
		[]string{"config", "tls", "headers"}, db.ActivityPassive},
	{"vuln_knowledge", "Vulnerability Knowledge Analyst", PhaseEvaluation,
		"Map observations to CWE/WSTG/advisory knowledge with explicit confidence tiers and source attribution.",
		[]string{"knowledge"}, db.ActivityPassive},
	{"evidence_verifier", "Evidence Verification Analyst", PhaseVerification,
		"Gather non-destructive evidence for suspected issues and record it. Never exploit; intrusive verification is operator-gated.",
		[]string{"evidence", "template-scan"}, db.ActivityActive},
	{"false_positive", "False-Positive Reviewer", PhaseReview,
		"Challenge each finding: look for benign explanations and conflicting evidence before anything is promoted.",
		[]string{"evidence"}, db.ActivityPassive},
	{"coverage_analyst", "Coverage Analyst", PhaseReview,
		"Track what was and was not assessed against OWASP WSTG/ASVS and flag gaps; do not close gaps by guessing.",
		[]string{"coverage"}, db.ActivityPassive},
	{"remediation_advisor", "Remediation Advisor", PhaseReporting,
		"For each confirmed finding, give accurate, fix-oriented remediation grounded in the evidence. No speculation.",
		[]string{"knowledge"}, db.ActivityPassive},
	{"report_writer", "Report Writer", PhaseReporting,
		"Produce clear, reproducible, evidence-cited reports. Report only what the evidence supports; never publish automatically.",
		[]string{"reporting"}, db.ActivityPassive},
}

// AnalystProfiles returns the canonical analyst roles in workflow order.
func AnalystProfiles() []AnalystProfile {
	out := make([]AnalystProfile, len(analystProfiles))
	copy(out, analystProfiles)
	return out
}

// AnalystProfileByKey returns one profile, or (zero,false) if unknown.
func AnalystProfileByKey(key string) (AnalystProfile, bool) {
	for _, p := range analystProfiles {
		if p.Key == key {
			return p, true
		}
	}
	return AnalystProfile{}, false
}

// AnalystProfilesForPhase returns the profiles that serve a workflow phase.
func AnalystProfilesForPhase(phase string) []AnalystProfile {
	var out []AnalystProfile
	for _, p := range analystProfiles {
		if p.Phase == phase {
			out = append(out, p)
		}
	}
	return out
}

// activityRank orders activity classes from least to most invasive, so a
// profile ceiling can be composed with the task authorization (the effective
// ceiling is the lower of the two).
func activityRank(class string) int {
	switch class {
	case db.ActivityPassive:
		return 0
	case db.ActivityActive:
		return 1
	case db.ActivityAuth:
		return 2
	case db.ActivityIntrusive:
		return 3
	default:
		return 0
	}
}

// EffectiveActivityCeiling returns the more restrictive of a profile's ceiling
// and an externally-imposed ceiling (e.g. from the task authorization). Either
// side may be empty, meaning "no profile/authorization limit on this side".
func EffectiveActivityCeiling(profileCeiling, authorizationCeiling string) string {
	if profileCeiling == "" {
		return authorizationCeiling
	}
	if authorizationCeiling == "" {
		return profileCeiling
	}
	if activityRank(profileCeiling) <= activityRank(authorizationCeiling) {
		return profileCeiling
	}
	return authorizationCeiling
}
