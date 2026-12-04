package sandbox

import (
	"strings"
	"testing"
)

func TestValidateExecRequestBoundsDenyRules(t *testing.T) {
	valid := ExecRequest{Argv: []string{"true"}, DenyRules: []DenyRule{
		{Kind: "domain_suffix", Pattern: "*.blocked.example"},
		{Kind: "exact_ip", Pattern: "203.0.113.9"},
	}}
	if err := ValidateExecRequest(&valid); err != nil {
		t.Fatalf("valid deny rules rejected: %v", err)
	}

	tooMany := ExecRequest{Argv: []string{"true"}}
	pat := strings.Repeat("a", MaxDenyPatternBytes)
	for i := 0; i < MaxDenyRules; i++ {
		tooMany.DenyRules = append(tooMany.DenyRules, DenyRule{Kind: "fuzzy_domain", Pattern: pat})
	}
	if err := ValidateExecRequest(&tooMany); err == nil || !strings.Contains(err.Error(), "MAX_ARG_STRLEN") {
		t.Fatalf("oversized ARTEX_DENY_RULES accepted: %v", err)
	}

	longKind := ExecRequest{Argv: []string{"true"}, DenyRules: []DenyRule{
		{Kind: strings.Repeat("k", MaxDenyKindBytes+1), Pattern: "example.com"},
	}}
	if err := ValidateExecRequest(&longKind); err == nil {
		t.Fatal("overlong deny kind accepted")
	}

	emptyPattern := ExecRequest{Argv: []string{"true"}, DenyRules: []DenyRule{
		{Kind: "exact_domain", Pattern: "  "},
	}}
	if err := ValidateExecRequest(&emptyPattern); err == nil {
		t.Fatal("empty deny pattern accepted")
	}
}
