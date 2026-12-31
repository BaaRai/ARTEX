package db

import (
	"strings"
	"testing"
)

func TestCoverageBlockerFromEntries(t *testing.T) {
	// Nothing used: pending MCP + pending skills + too few skills used.
	b := CoverageBlockerFromEntries([]MCPSkillCoverageEntry{
		{Kind: "mcp_server", Name: "fetch", Status: "pending"},
		{Kind: "skill", Name: "api-recon", Status: "pending"},
		{Kind: "skill", Name: "api-security", Status: "pending"},
		{Kind: "skill", Name: "finding-evidence", Status: "pending"},
	})
	if !strings.Contains(b, "fetch") || !strings.Contains(b, "api-recon") || !strings.Contains(b, "at least 3") {
		t.Fatalf("expected full blocker, got %q", b)
	}

	// All used/skipped but only 1 skill used: still blocked.
	b = CoverageBlockerFromEntries([]MCPSkillCoverageEntry{
		{Kind: "mcp_server", Name: "fetch", Status: "used", Uses: 2},
		{Kind: "mcp_server", Name: "metasploit-mcp", Status: "skipped", Reason: "destructive, out of scope"},
		{Kind: "skill", Name: "api-recon", Status: "used", Uses: 1},
		{Kind: "skill", Name: "ad-recon-enum", Status: "skipped", Reason: "no AD surface"},
	})
	if !strings.Contains(b, "only 1 distinct") {
		t.Fatalf("expected min-skills blocker, got %q", b)
	}

	// Satisfied: every MCP used/skipped, >=3 skills used, rest skipped.
	b = CoverageBlockerFromEntries([]MCPSkillCoverageEntry{
		{Kind: "mcp_server", Name: "fetch", Status: "used", Uses: 1},
		{Kind: "mcp_server", Name: "redirector", Status: "skipped", Reason: "scope_domains empty, out of scope"},
		{Kind: "skill", Name: "api-recon", Status: "used", Uses: 1},
		{Kind: "skill", Name: "api-security", Status: "used", Uses: 1},
		{Kind: "skill", Name: "finding-evidence", Status: "used", Uses: 1},
		{Kind: "skill", Name: "mobile-security-playbooks", Status: "skipped", Reason: "no mobile surface"},
	})
	if b != "" {
		t.Fatalf("expected no blocker, got %q", b)
	}
}

func TestCoverageBlockerFromEntries_CapsSkillsToCatalogue(t *testing.T) {
	// Empty catalogue must not block every fresh task forever.
	if b := CoverageBlockerFromEntries(nil); b != "" {
		t.Fatalf("empty catalogue should not block, got %q", b)
	}
	// Two catalogue skills: both must be used (or skipped) and both used clears the floor.
	b := CoverageBlockerFromEntries([]MCPSkillCoverageEntry{
		{Kind: "skill", Name: "a", Status: "used"},
		{Kind: "skill", Name: "b", Status: "pending"},
	})
	if !strings.Contains(b, "at least 2") {
		t.Fatalf("expected floor of 2 from catalogue size, got %q", b)
	}
	b = CoverageBlockerFromEntries([]MCPSkillCoverageEntry{
		{Kind: "skill", Name: "a", Status: "used"},
		{Kind: "skill", Name: "b", Status: "used"},
	})
	if b != "" {
		t.Fatalf("all catalogue skills used should clear gate, got %q", b)
	}
}

func TestCoverageIntentBlocker(t *testing.T) {
	// Empty plan: no impossible requirement (a deployment with MCP/skills off
	// must still be able to settle intents).
	if b := CoverageIntentBlocker(nil, 0, 0); b != "" {
		t.Fatalf("empty plan should not block, got %q", b)
	}
	// All MCP servers skipped as destructive/out-of-scope, skills still usable:
	// no MCP call is required, but at least one skill invocation is.
	entries := []MCPSkillCoverageEntry{
		{Kind: "mcp_server", Name: "metasploit", Status: "skipped", Reason: "destructive for this target"},
		{Kind: "skill", Name: "api-recon", Status: "pending"},
	}
	if b := CoverageIntentBlocker(entries, 0, 0); !strings.Contains(b, "no skill invocation") || strings.Contains(b, "MCP tool call") {
		t.Fatalf("expected only skill blocker, got %q", b)
	}
	if b := CoverageIntentBlocker(entries, 0, 1); b != "" {
		t.Fatalf("skill call should satisfy all-skipped-MCP plan, got %q", b)
	}
	// Pending MCP server: an MCP call and a skill invocation are both required.
	entries = []MCPSkillCoverageEntry{
		{Kind: "mcp_server", Name: "fetch", Status: "pending"},
		{Kind: "skill", Name: "api-recon", Status: "pending"},
	}
	if b := CoverageIntentBlocker(entries, 0, 0); !strings.Contains(b, "MCP tool call") || !strings.Contains(b, "skill invocation") {
		t.Fatalf("expected both blockers, got %q", b)
	}
	if b := CoverageIntentBlocker(entries, 1, 1); b != "" {
		t.Fatalf("both recorded should clear, got %q", b)
	}
}
