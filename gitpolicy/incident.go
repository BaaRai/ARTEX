package gitpolicy

import (
	"sort"
	"strings"
)

const (
	Sentinel           = "ARTEX_INCIDENT "
	IncidentReason     = "git_config_neutralized"
	IncidentDiagnostic = Sentinel + IncidentReason

	IncidentSourceHost    = "host"
	IncidentSourceSandbox = "sandbox"
)

// Incident records a defensive Git policy action without process identifiers,
// configuration values or subsection names. It is not evidence of code
// execution on the target.
type Incident struct {
	Reason string   `json:"reason"`
	Source string   `json:"source"`
	Keys   []string `json:"keys,omitempty"`
	Hooks  bool     `json:"hooks_disabled"`
}

// Summary is the operator-facing explanation of the local safety action.
func (n Incident) Summary() string {
	return "Hostile git config was neutralized before git ran. This is a local runtime incident, not evidence of RCE on the target."
}

// NewIncident records only known top-level Git config categories. Older
// supervisors can supply full keys; the same reduction applies to those keys.
func NewIncident(source string, keys []string, hooks bool) Incident {
	seen := make(map[string]bool)
	var categories []string
	for _, key := range keys {
		section, _, _ := strings.Cut(strings.ToLower(key), ".")
		category := "other"
		for _, rule := range hostileKeys {
			if section == rule.Section {
				category = rule.Section
				break
			}
		}
		if !seen[category] {
			seen[category] = true
			categories = append(categories, category)
		}
	}
	sort.Strings(categories)
	return Incident{
		Reason: IncidentReason,
		Source: source,
		Keys:   categories,
		Hooks:  hooks,
	}
}
