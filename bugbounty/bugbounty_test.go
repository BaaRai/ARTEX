package bugbounty

import "testing"

func TestEngineTools(t *testing.T) {
	got := map[string]bool{}
	for _, tool := range New(nil).Tools() {
		got[tool.Name()] = true
	}
	for _, name := range []string{
		"bugbounty_catalog", "bugbounty_reward_tiers", "bugbounty_scope_add", "bugbounty_scope_list",
		"bugbounty_report_record", "bugbounty_report_list", "bugbounty_report_triage",
		"bugbounty_report_award", "bugbounty_disclosure_set",
	} {
		if !got[name] {
			t.Fatalf("missing tool %s", name)
		}
	}
	if len(ToolMetas()) != len(got) {
		t.Fatalf("ToolMetas count = %d, want %d", len(ToolMetas()), len(got))
	}
}


