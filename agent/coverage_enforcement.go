package agent

import (
	"context"
	"encoding/json"
	"fmt"

	actool "github.com/Autumn-27/norma/tool"
)

// MCP/skill coverage enforcement (operator order 2026-12-31): all agents are
// bound to all connected MCP tools and all skills (server/assembly.go), every
// task carries a coverage plan (db/mcp_skill_coverage.go), and completion
// (prove_goal last goal / goal_met) is code-gated on that plan. These two
// tools let planner/workers inspect the plan and record reasoned skips.

func (t *ToolSet) mcpSkillCoverageBlocker() (string, error) {
	if t.ts == nil {
		return "", nil // task-less registry instance: nothing to gate
	}
	if t.taskID <= 0 {
		return "MCP/skill coverage gate: task id unknown in this run, coverage cannot be verified (fail-closed)", nil
	}
	return t.ts.MCPSkillCoverageBlocker(t.taskID)
}

// mcpSkillCoverageBlock renders the current pending coverage gate for the
// planner's situational input so every round sees it (the static system prompt
// alone only tells the model the rule exists).
func (t *ToolSet) mcpSkillCoverageBlock() string {
	if t.ts == nil || t.taskID <= 0 {
		return ""
	}
	blocker, err := t.ts.MCPSkillCoverageBlocker(t.taskID)
	if err != nil {
		return "\n\n[MCP/skill coverage gate unavailable — completion is fail-closed]: " + err.Error()
	}
	if blocker == "" {
		return ""
	}
	return "\n\n[MCP/skill coverage pending — the task CANNOT complete until this gate is satisfied]: " + blocker +
		"\nUse coverage_status to inspect the plan. Dispatch pending MCP servers/skills across intents via add_intent so workers execute them, or call record_coverage_skip with entries=[{kind,name,reason}] for entries that are destructive/out-of-scope/not relevant to this target. At least 3 distinct skills must actually be invoked (never skip all skills)."
}

func (t *ToolSet) coverageStatus() actool.CoreTool {
	return t.writeExpTool("coverage_status",
		"Show this task's MCP/skill coverage plan: every enabled MCP server and every catalogue skill with status pending|used|skipped (used is verified from recorded tool/skill calls, not claims). The task cannot complete while any entry is pending, and at least 3 distinct skills must be actually used. Call this before prove_goal/goal_met and when planning intents: assign pending MCP servers/skills to workers.",
		obj(map[string]any{}),
		func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			if t.taskID <= 0 {
				return actool.Errorf("coverage_status requires a task context"), nil
			}
			entries, err := t.ts.MCPSkillCoverage(t.taskID)
			if err != nil {
				return actool.Errorf("coverage_status failed: " + err.Error()), nil
			}
			blocker := ""
			if b, err := t.ts.MCPSkillCoverageBlocker(t.taskID); err == nil {
				blocker = b
			}
			return jsonResult(map[string]any{"entries": entries, "blocker": blocker, "complete": blocker == ""})
		})
}

func (t *ToolSet) recordCoverageSkip() actool.CoreTool {
	return t.writeExpTool("record_coverage_skip",
		"Record that an MCP server or skill will NOT be used in this task, with the concrete reason (destructive for this target, out of the approved scope, no relevant surface, missing binary/licence). Bulk: pass entries=[{kind:\"mcp_server\"|\"skill\", name, reason}, ...]. Every pending entry in coverage_status must end up used or skip-recorded before the task can complete; skipping a relevant, safe, in-scope tool to save effort is not a valid reason. Used entries cannot be rewritten as skipped.",
		obj(map[string]any{
			"entries": map[string]any{"type": "array", "items": obj(map[string]any{
				"kind":   str("mcp_server or skill"),
				"name":   str("exact MCP server or skill name from coverage_status"),
				"reason": str("concrete destructive / out-of-scope / not-relevant reason for this target"),
			}, "kind", "name", "reason")},
		}, "entries"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.taskID <= 0 {
				return actool.Errorf("record_coverage_skip requires a task context"), nil
			}
			var a struct {
				Entries []struct {
					Kind   string `json:"kind"`
					Name   string `json:"name"`
					Reason string `json:"reason"`
				} `json:"entries"`
			}
			if err := json.Unmarshal(in, &a); err != nil || len(a.Entries) == 0 {
				return actool.Errorf("entries must be a non-empty array of {kind,name,reason}"), nil
			}
			var done, failed []string
			for _, e := range a.Entries {
				if err := t.ts.RecordMCPSkillCoverageSkip(t.taskID, e.Kind, e.Name, e.Reason); err != nil {
					failed = append(failed, fmt.Sprintf("%s %q: %v", e.Kind, e.Name, err))
				} else {
					done = append(done, e.Kind+" "+e.Name)
				}
			}
			return jsonResult(map[string]any{"recorded": done, "failed": failed})
		})
}
