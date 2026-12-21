package db

import (
	"fmt"
	"regexp"
	"strings"
)

// ObservationToolNames are the ARTEX domain tools whose results stay
// authoritative evidence: each one reads something outside the task's own saved
// state (a decompiler, a scanner or crawler output file on disk). Every other
// ARTEX domain tool answers from, or writes back, the task's saved knowledge or
// the model's own text, so its result can never corroborate a fact.
var ObservationToolNames = []string{
	"ghidra_analyze", "ghidra_attack_surface", "ghidra_decompile", "ghidra_functions",
	"ghidra_job", "ghidra_status", "ghidra_strings",
	"ingest_android_surface", "ingest_bbot", "ingest_scan_output",
}

// KnowledgeToolNames are the ARTEX domain tools whose results are excluded from
// authoritative tool_result evidence (authoritativeToolResultFilter's second
// layer). The list is enumerated from the real tool registry
// (agent.ToolSet.AllDomainTools plus the coverage tools and list_worker_traces
// that AllDomainTools leaves out); agent's registry test fails when a tool is
// in neither this list nor ObservationToolNames. Reasons per group:
//
//   - tools that return saved facts, findings, assets, goals, traces or briefs:
//     node_detail, list_facts, list_findings, list_goals, list_assets,
//     list_companies, list_task_credentials, list_untested_assets, graph_overview,
//     task_brief, get_intent_context, get_worker_output, get_worker_trace,
//     list_worker_traces, search_all_worker_traces, list_planning_continuations,
//     expand_digest;
//   - tools that echo what the model just wrote: record_fact, report_finding,
//     insert_assets, save_task_credential, record_capability, record_coverage,
//     upsert_hypothesis, add_hint, steer_work, kill_work, add_company_scope,
//     add_task_scope, set_constraints, report_planning_wait;
//   - planner text: prove_goal (its reason and the goal text), add_intent (the
//     intent summary), set_goals (goal text), goal_met;
//   - reference text and platform state, not an observation of a target:
//     knowledge_lookup (ATT&CK/WSTG/CWE entries), lease_status, wait_for_lease,
//     network_access.
var KnowledgeToolNames = []string{
	"add_company_scope", "add_hint", "add_intent", "add_task_scope", "expand_digest",
	"get_intent_context", "get_worker_output", "get_worker_trace", "goal_met",
	"graph_overview", "insert_assets", "kill_work", "knowledge_lookup", "lease_status",
	"list_assets", "list_companies", "list_facts", "list_findings", "list_goals",
	"list_planning_continuations", "list_task_credentials", "list_untested_assets",
	"list_worker_traces", "network_access", "node_detail", "prove_goal", "record_capability",
	"record_coverage", "record_fact", "report_finding", "report_planning_wait",
	"save_task_credential", "search_all_worker_traces", "set_constraints", "set_goals",
	"steer_work", "task_brief", "upsert_hypothesis", "wait_for_lease",
}

var toolNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// toolResultToolNamesSQL is the names of the tools a tool_result row of alias a
// ran, as a text[]: the row's own tool, or for an ExecuteExtraTool result (the
// wrapper every deferred and MCP tool is recorded under) EVERY "tool_name" value
// in the input of the tool_use row with the same tool_use_id, the nested ones
// too; an MCP prefix (mcp__server__) is stripped from each. The raw input is
// scanned, not parsed, so malformed JSON and \u0000 cannot make the lookup
// error, and a nested "tool_name" cannot hide the top-level one behind the first
// match. Empty when the input is not recorded.
// scripts/sql/provenance-reread-metric.sql carries this text verbatim; a test
// keeps the two equal.
const toolResultToolNamesSQL = `(CASE WHEN a.tool IS NULL OR a.tool='ExecuteExtraTool' THEN COALESCE(
    (SELECT ARRAY(SELECT regexp_replace(m[1], '^mcp__.*__', '')
                    FROM regexp_matches(u.detail, '"tool_name"\s*:\s*"([^"]+)"', 'g') AS m)
       FROM activity u
      WHERE u.exploration_id=a.exploration_id AND u.kind='tool_use'
        AND COALESCE(a.tool_use_id,'')<>'' AND u.tool_use_id=a.tool_use_id
      ORDER BY u.id DESC LIMIT 1), ARRAY[]::text[])
  ELSE ARRAY[regexp_replace(a.tool, '^mcp__.*__', '')] END)`

// observedToolResultFilter is authoritativeToolResultFilter without the results
// of ARTEX's own knowledge tools (KnowledgeToolNames), attributed to the inner
// tool for ExecuteExtraTool results (any inner name in the list excludes the
// result: fail closed), and rows marked metadata.source = 'loci_recall' (text
// recalled from another task, never an observation of this one). The query must
// alias activity as a.
var observedToolResultFilter = authoritativeToolResultFilter + `
  AND COALESCE(a.metadata->>'source','') <> 'loci_recall'
  AND NOT (` + toolResultToolNamesSQL + ` && ` + sqlTextArray(KnowledgeToolNames) + `)`

// sqlTextArray renders names as a SQL text[] literal. Names are code constants,
// so a name that is not a plain identifier is a programming error.
func sqlTextArray(names []string) string {
	q := make([]string, len(names))
	for i, n := range names {
		if !toolNameRe.MatchString(n) {
			panic(fmt.Sprintf("db: tool name %q is not a plain identifier", n))
		}
		q[i] = "'" + n + "'"
	}
	return "ARRAY[" + strings.Join(q, ",") + "]::text[]"
}
