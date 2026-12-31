package db

import (
	"database/sql"
	"fmt"
	"sort"
	"strings"
)

// MCP/skill coverage enforcement (operator order 2026-12-31): every new task
// gets a coverage plan naming EVERY enabled MCP server and EVERY skill in the
// catalogue. A task cannot complete until each entry is either actually used
// (verified from tool_usage / skill_usage records, never from an agent claim)
// or explicitly skipped with a recorded reason (destructive, out of scope, or
// not relevant to this target). At least MinSkillsUsed distinct skills must
// have been really invoked, so "skip everything" cannot satisfy the gate.

const MinSkillsUsedForCompletion = 3

type MCPSkillCoverageEntry struct {
	Kind   string `json:"kind"` // mcp_server | skill
	Name   string `json:"name"`
	Status string `json:"status"` // pending | used | skipped
	Reason string `json:"reason,omitempty"`
	Uses   int    `json:"uses"`
}

// seedMCPSkillCoveragePlan inserts the pending plan inside task creation.
func seedMCPSkillCoveragePlan(tx *sql.Tx, taskID, expID int64) error {
	if _, err := tx.Exec(`
INSERT INTO mcp_skill_coverage(task_id, exploration_id, kind, name)
SELECT $1, $2, 'mcp_server', name FROM mcp_servers WHERE enabled
ON CONFLICT (task_id, kind, name) DO NOTHING`, taskID, expID); err != nil {
		return fmt.Errorf("seed mcp coverage plan: %w", err)
	}
	if _, err := tx.Exec(`
INSERT INTO mcp_skill_coverage(task_id, exploration_id, kind, name)
SELECT $1, $2, 'skill', skill_name FROM (SELECT DISTINCT skill_name FROM agent_skill_visibility WHERE enabled) s
ON CONFLICT (task_id, kind, name) DO NOTHING`, taskID, expID); err != nil {
		return fmt.Errorf("seed skill coverage plan: %w", err)
	}
	return nil
}

// EnsureMCPSkillCoveragePlan lazily seeds the plan for tasks created before
// this enforcement existed (or by a path that bypassed CreateTaskWithOptions).
func (s *ExplorationStore) EnsureMCPSkillCoveragePlan(taskID int64) error {
	if taskID <= 0 {
		return fmt.Errorf("coverage plan needs a task id")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := seedMCPSkillCoveragePlan(tx, taskID, s.expID); err != nil {
		return err
	}
	return tx.Commit()
}

// RefreshMCPSkillCoverage marks entries used from the real usage ledgers:
// MCP tools are metered as tool_usage rows named mcp__<server>__<tool>;
// skills as skill_usage rows with found=true. Agent claims never count.
func (s *ExplorationStore) RefreshMCPSkillCoverage(taskID int64) error {
	if err := s.EnsureMCPSkillCoveragePlan(taskID); err != nil {
		return err
	}
	if _, err := s.db.Exec(`
UPDATE mcp_skill_coverage c SET status='used', uses=u.n, updated_at=now()
FROM (SELECT split_part(tool_key,'__',2) AS server, count(*) AS n
      FROM tool_usage
      WHERE (task_id=$1 OR exploration_id=$2) AND tool_key LIKE 'mcp\_\_%\_\_%'
      GROUP BY 1) u
WHERE c.task_id=$1 AND c.kind='mcp_server' AND c.name=u.server`, taskID, s.expID); err != nil {
		return fmt.Errorf("refresh mcp coverage: %w", err)
	}
	if _, err := s.db.Exec(`
UPDATE mcp_skill_coverage c SET status='used', uses=u.n, updated_at=now()
FROM (SELECT skill, count(*) AS n FROM skill_usage
      WHERE (task_id=$1 OR exploration_id=$2) AND found
      GROUP BY 1) u
WHERE c.task_id=$1 AND c.kind='skill' AND c.name=u.skill`, taskID, s.expID); err != nil {
		return fmt.Errorf("refresh skill coverage: %w", err)
	}
	return nil
}

// MCPSkillCoverage returns the refreshed plan for a task.
func (s *ExplorationStore) MCPSkillCoverage(taskID int64) ([]MCPSkillCoverageEntry, error) {
	if err := s.RefreshMCPSkillCoverage(taskID); err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT kind,name,status,reason,uses FROM mcp_skill_coverage WHERE task_id=$1 ORDER BY kind,name`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MCPSkillCoverageEntry
	for rows.Next() {
		var e MCPSkillCoverageEntry
		if err := rows.Scan(&e.Kind, &e.Name, &e.Status, &e.Reason, &e.Uses); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// RecordMCPSkillCoverageSkip records a reasoned skip. A skip is only valid
// for a destructive / out-of-scope / not-relevant entry and must carry a
// concrete reason; used entries cannot be rewritten as skipped.
func (s *ExplorationStore) RecordMCPSkillCoverageSkip(taskID int64, kind, name, reason string) error {
	kind = strings.TrimSpace(kind)
	name = strings.TrimSpace(name)
	reason = strings.TrimSpace(reason)
	if kind != "mcp_server" && kind != "skill" {
		return fmt.Errorf("kind must be mcp_server or skill")
	}
	if name == "" {
		return fmt.Errorf("name is required")
	}
	if len(reason) < 20 {
		return fmt.Errorf("skip reason too short: state concretely why %s %q is destructive, out of scope, or not relevant to this target", kind, name)
	}
	if err := s.RefreshMCPSkillCoverage(taskID); err != nil {
		return err
	}
	res, err := s.db.Exec(`UPDATE mcp_skill_coverage SET status='skipped', reason=$4, updated_at=now()
		WHERE task_id=$1 AND kind=$2 AND name=$3 AND status='pending'`, taskID, kind, name, reason)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("no pending %s entry named %q in this task's coverage plan (already used/skipped, or not in catalogue)", kind, name)
	}
	return nil
}

// MCPSkillCoverageBlocker returns "" when the task may complete, else a
// human-readable blocker naming every pending MCP server / skill.
func (s *ExplorationStore) MCPSkillCoverageBlocker(taskID int64) (string, error) {
	entries, err := s.MCPSkillCoverage(taskID)
	if err != nil {
		return "", err
	}
	return CoverageBlockerFromEntries(entries), nil
}

// CoverageBlockerFromEntries is the pure gate logic (unit-tested).
func CoverageBlockerFromEntries(entries []MCPSkillCoverageEntry) string {
	var pendingMCP, pendingSkill []string
	skillsUsed, skillsTotal := 0, 0
	for _, e := range entries {
		switch {
		case e.Status == "pending" && e.Kind == "mcp_server":
			pendingMCP = append(pendingMCP, e.Name)
		case e.Status == "pending" && e.Kind == "skill":
			pendingSkill = append(pendingSkill, e.Name)
			if e.Kind == "skill" {
				skillsTotal++
			}
		case e.Kind == "skill":
			skillsTotal++
			if e.Status == "used" {
				skillsUsed++
			}
		}
	}
	// A task cannot invoke more distinct skills than the catalogue contains;
	// cap the minimum so a fresh/empty catalogue does not block completion
	// forever while a normal catalogue still requires all 3.
	requiredSkills := MinSkillsUsedForCompletion
	if skillsTotal < requiredSkills {
		requiredSkills = skillsTotal
	}
	sort.Strings(pendingMCP)
	sort.Strings(pendingSkill)
	var parts []string
	if len(pendingMCP) > 0 {
		parts = append(parts, fmt.Sprintf("%d MCP server(s) neither used nor skip-recorded: %s — use at least one safe/relevant tool from each (mcp__<server>__*) or record_coverage_skip with a destructive/out-of-scope reason", len(pendingMCP), strings.Join(pendingMCP, ", ")))
	}
	if len(pendingSkill) > 0 {
		parts = append(parts, fmt.Sprintf("%d skill(s) neither used nor skip-recorded: %s — invoke relevant skills via the Skill tool or record_coverage_skip with a not-relevant reason", len(pendingSkill), strings.Join(pendingSkill, ", ")))
	}
	if skillsUsed < requiredSkills {
		parts = append(parts, fmt.Sprintf("only %d distinct skill(s) actually used; at least %d relevant skills must be invoked via the Skill tool before completion", skillsUsed, requiredSkills))
	}
	if len(parts) == 0 {
		return ""
	}
	return "MCP/skill coverage gate: " + strings.Join(parts, "; ")
}

// IntentMCPSkillUsage counts real MCP tool calls and skill invocations
// recorded against one intent (worker completion gate).
func (d *DB) IntentMCPSkillUsage(intentID int64) (mcpCalls, skillCalls int, err error) {
	err = d.QueryRow(`SELECT
		(SELECT count(*) FROM tool_usage WHERE intent_id=$1 AND tool_key LIKE 'mcp\_\_%\_\_%'),
		(SELECT count(*) FROM skill_usage WHERE intent_id=$1 AND found)`, intentID).Scan(&mcpCalls, &skillCalls)
	return mcpCalls, skillCalls, err
}

// CoverageIntentBlocker returns "" when a worker intent may settle done, else a
// human-readable reason. It enforces the per-intent rule (>=1 real MCP call and
// >=1 real skill invocation) only for kinds the task plan can actually satisfy:
// an empty plan, or a kind whose entries were all skip-recorded as destructive
// or out of scope, must not deadlock every intent. Pending/used entries keep
// the strict requirement (calling a used tool again still counts).
func CoverageIntentBlocker(entries []MCPSkillCoverageEntry, mcpCalls, skillCalls int) string {
	needMCP, needSkill := false, false
	for _, e := range entries {
		if e.Status == "skipped" {
			continue
		}
		switch e.Kind {
		case "mcp_server":
			needMCP = true
		case "skill":
			needSkill = true
		}
	}
	var parts []string
	if needMCP && mcpCalls == 0 {
		parts = append(parts, "no MCP tool call recorded for this intent")
	}
	if needSkill && skillCalls == 0 {
		parts = append(parts, "no skill invocation recorded for this intent")
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, "; ")
}
