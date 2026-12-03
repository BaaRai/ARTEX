package detect

import (
	"encoding/json"
	"fmt"
	"strings"
)

// FinalRule is a rule as the run records it: what the model wrote plus its validation state. A dropped rule
// carries the code that dropped it and is recorded as syntax_error.
type FinalRule struct {
	Rule         SRule
	Validation   string
	PositiveHits *int
	BaselineHits *int
	Detail       json.RawMessage
	DropCode     string
	Repairs      int
}

// StageEntry is one stage of the stage report. Reason is the model's one-line reason (at most 200 characters)
// and is untrusted text: it is shown like a rule body.
type StageEntry struct {
	Status  string `json:"status"` // rule, skipped, unsupported or none
	Count   int    `json:"count"`
	Dropped int    `json:"dropped,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// BuildReport builds the stage report from shape R, the rules and the skipped stages of shape S.
func BuildReport(r *ShapeR, rules []FinalRule, skipped []SSkip) map[string]StageEntry {
	out := map[string]StageEntry{}
	for _, st := range Stages {
		e := StageEntry{Status: "none"}
		if r != nil && !r.Stages[st].Supported {
			e = StageEntry{Status: "unsupported", Reason: r.Stages[st].Reason}
		}
		for _, k := range skipped {
			if k.Stage == st {
				e = StageEntry{Status: "skipped", Reason: k.Reason}
			}
		}
		for _, fr := range rules {
			if fr.Rule.Stage != st {
				continue
			}
			if fr.DropCode != "" {
				e.Dropped++
				continue
			}
			e.Status = "rule"
			e.Count++
			e.Reason = ""
		}
		out[st] = e
	}
	return out
}

// Outcome is the overall outcome of a run, computed by code from the valid rules. A run without a valid rule is
// no_rules; without validation every rule is unvalidated.
func Outcome(rules []FinalRule) string {
	n, v, g := 0, 0, 0
	for _, r := range rules {
		if r.DropCode != "" {
			continue
		}
		n++
		switch r.Validation {
		case StateValidated:
			v++
		case StateTelemetryGap:
			g++
		}
	}
	switch {
	case n == 0:
		return "no_rules"
	case v == n:
		return "validated"
	case v > 0:
		return "partial"
	case g == n:
		return "telemetry_gap"
	}
	return "unvalidated"
}

// Summary is the code-generated summary of a run: counts and codes only, no model or target text.
func Summary(outcome string, report map[string]StageEntry, rules []FinalRule) string {
	n, dropped := 0, 0
	for _, r := range rules {
		if r.DropCode != "" {
			dropped++
		} else {
			n++
		}
	}
	var parts []string
	for _, st := range Stages {
		e := report[st]
		s := st + ": " + e.Status
		if e.Count > 0 {
			s += fmt.Sprintf(" (%d)", e.Count)
		}
		parts = append(parts, s)
	}
	text := fmt.Sprintf("Outcome %s. %d Sigma rule(s) recorded", outcome, n)
	if dropped > 0 {
		text += fmt.Sprintf(", %d rejected by the server check", dropped)
	}
	return text + ". Stages - " + strings.Join(parts, "; ") + "."
}
