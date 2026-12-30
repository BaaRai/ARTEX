package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) seedFindingWorkflowTools() {
	const hostSearchDescriptionFlag = "finding_workflow_tools_v3_host_search_description"
	if value, _, _ := s.m.pg.GetSetting(hostSearchDescriptionFlag); value != "true" {
		// Only replace the original built-in text. A user-edited description is
		// authoritative and must survive upgrades.
		legacy := "Query the target traffic already captured by the recording proxy (host is required; URL substrings or body keywords can further filter). body_contains runs a full-text search across captured request/response headers and bodies, supporting any substring and Chinese (at least 3 characters) — useful for finding passwords, keys, errors, intranet addresses, etc. in responses. Only an ultra-light index (id/method/url/status/resp_len) is returned, without any response content. By default only 3 entries are returned, at most 10 per page; use page to paginate when there are many results (page starts at 0); use traffic_get(id) to see the raw request/response of an entry. Use it first to review visited resources and find endpoints, avoiding repeated curl of the same URL."
		if _, err := s.m.pg.Exec(`UPDATE tools SET description=$1,updated_at=now() WHERE key='traffic_search' AND system AND description=$2`, traffic.TrafficSearchDescription, legacy); err != nil {
			// Log and leave the flag unset so the next startup retries; do not
			// return, or a transient error here would also skip the reporter
			// migration below — the two are independent.
			log.Printf("[evidence] upgrade traffic_search description: %v", err)
		} else {
			_ = s.m.pg.SetSetting(hostSearchDescriptionFlag, "true")
		}
	}
	const getRewriteDescriptionFlag = "traffic_get_rewrite_description_v1"
	if value, _, _ := s.m.pg.GetSetting(getRewriteDescriptionFlag); value != "true" {
		// Same rule: only the original built-in text is replaced.
		legacy := "Fetch the raw request/response of one captured traffic record by id (truncated when too large). Use together with traffic_search to avoid re-curling. A WebSocket (status 101) or SSE (text/event-stream) record shows only its handshake here; read its messages with traffic_messages."
		if _, err := s.m.pg.Exec(`UPDATE tools SET description=$1,updated_at=now() WHERE key='traffic_get' AND system AND description=$2`, traffic.TrafficGetDescription, legacy); err != nil {
			log.Printf("[evidence] upgrade traffic_get description: %v", err)
		} else {
			_ = s.m.pg.SetSetting(getRewriteDescriptionFlag, "true")
		}
	}
	const flag = "finding_workflow_tools_v2_reporter"
	if value, _, _ := s.m.pg.GetSetting(flag); value == "true" {
		return
	}
	for _, key := range []string{"report_finding", "add_hint", "add_task_hint"} {
		row, err := s.m.pg.GetTool(key)
		if err != nil {
			log.Printf("[evidence] load %s: %v", key, err)
			return
		}
		if row == nil || !row.System {
			continue
		}
		var schema map[string]any
		if err := json.Unmarshal(row.Schema, &schema); err != nil {
			log.Printf("[evidence] invalid schema for %s: %v", key, err)
			return
		}
		if schema == nil {
			log.Printf("[evidence] missing object schema for %s", key)
			return
		}
		props := objectProperty(schema, "properties")
		if key == "report_finding" {
			if _, exists := props["evidence_hint_id"]; !exists {
				props["evidence_hint_id"] = map[string]any{"type": "integer", "description": "optional: the hint ID in this task corresponding to this finding; the traffic_refs saved with that hint are bound as well; omit when there is no hint"}
			}
		} else {
			if _, exists := props["traffic_refs"]; !exists {
				props["traffic_refs"] = agent.HintTrafficSchema()
			}
			hints := objectProperty(props, "hints")
			if _, exists := hints["type"]; !exists {
				hints["type"] = "array"
			}
			items := objectProperty(hints, "items")
			if _, ok := items["type"]; !ok {
				items["type"] = "object"
			}
			itemProps := objectProperty(items, "properties")
			for name, value := range map[string]any{"text": strParam("hint content"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": agent.HintTrafficSchema()} {
				if _, exists := itemProps[name]; !exists {
					itemProps[name] = value
				}
			}
		}
		raw, _ := json.Marshal(schema)
		result, err := s.m.pg.Exec(`UPDATE tools SET schema=$2::jsonb,updated_at=now() WHERE key=$1 AND system AND schema=$3::jsonb`, key, string(raw), string(row.Schema))
		if err != nil {
			log.Printf("[evidence] upgrade %s: %v", key, err)
			return
		}
		if n, _ := result.RowsAffected(); n != 1 {
			return
		} // preserve concurrent user edits
	}
	// Upgrade only the original default binding. Customized lists and enabled
	// flags survive; the one-time flag also preserves future user unbinding.
	readers := `["worker","reporter"]`
	for _, key := range []string{"traffic_search", "traffic_get", "traffic_blob", "traffic_messages"} {
		if _, err := s.m.pg.Exec(`UPDATE tools SET agents=$2::jsonb WHERE key=$1 AND system AND (agents='["worker"]'::jsonb OR (agents @> '["worker","planner","mainagent","auto","pentest"]'::jsonb AND jsonb_array_length(agents)=5))`, key, readers); err != nil {
			return
		}
	}
	if _, err := s.m.pg.Exec(`UPDATE tools SET agents=$1::jsonb WHERE key='get_finding_traffic' AND system AND agents @> '["auto","reporter"]'::jsonb AND jsonb_array_length(agents)=2`, `["auto","reporter","worker","planner","mainagent","pentest"]`); err != nil {
		return
	}
	// Replace the previous code default only; preserve customized binding lists.
	if _, err := s.m.pg.Exec(`UPDATE tools SET agents='["reporter"]'::jsonb WHERE key='bind_finding_traffic' AND system AND agents @> '["worker","planner","mainagent","auto","pentest"]'::jsonb AND jsonb_array_length(agents)=5`); err != nil {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("reporter", []string{"bind_finding_traffic"}); err != nil {
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

func objectProperty(parent map[string]any, key string) map[string]any {
	value, ok := parent[key].(map[string]any)
	if !ok {
		value = map[string]any{}
		parent[key] = value
	}
	return value
}

func (s *Server) agentFindingTrafficAccess(ctx context.Context, id int64, write bool) error {
	if id <= 0 {
		return errors.New("finding_id must be the standalone finding record ID, not an exploration node ID")
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		return err
	}
	if f == nil {
		return fmt.Errorf("%w: finding_id=%d. Evidence tools use the standalone finding record ID; read it from the finding_id field of list_task_findings / get_task_node_detail; do not pass id / finding_node_id", db.ErrFindingNotFound, id)
	}
	if s.callerIsFindingAdmin(ctx) {
		return nil // operator-granted verification task: cross-task evidence read/write
	}
	ids := findingCallerTaskIDs(ctx)
	if len(ids) == 0 {
		return errors.New("the current task cannot read this finding: traffic evidence tools require a task context")
	}
	inherited := false
	for _, id := range ids {
		task := s.m.ResolveTask(strconv.FormatInt(id, 10))
		if task == nil {
			continue
		}
		_, in, allowed := findingProvenanceInTask(task, f.TaskID)
		if !allowed {
			continue
		}
		if !in {
			return nil // the finding belongs to this caller task
		}
		inherited = true
	}
	if inherited {
		if write {
			return errors.New("traffic evidence of an inherited finding is read-only; modify it in the source task")
		}
		return nil
	}
	return errors.New("the current task cannot read this finding")
}

// findingCallerTaskIDs returns the task ids the current tool call may act for:
// the task run's own TaskID, else the task(s) whose trigger started this chat run
// (agent.SourceTasksFrom, the server-owned value attached at run start). Empty
// means the caller has no task context at all (manual chat) and must fail closed.
func findingCallerTaskIDs(ctx context.Context) []int64 {
	if ri := agent.RunInfoFrom(ctx); ri.TaskID > 0 {
		return []int64{ri.TaskID}
	}
	return agent.SourceTasksFrom(ctx)
}

// findingReportWritableByCaller refuses update_finding_report for a finding the
// caller's task does not own: another task's finding, a finding inherited into
// the caller's task (the existing read-only model), or an unknown caller task.
func (s *Server) findingReportWritableByCaller(ctx context.Context, f *db.DBFinding) error {
	ids := findingCallerTaskIDs(ctx)
	if len(ids) == 0 {
		return errors.New("update_finding_report requires a task context; manual chats cannot write a finding's report")
	}
	if s.callerIsFindingAdmin(ctx) {
		return nil // operator-granted verification task
	}
	inherited := false
	for _, id := range ids {
		task := s.m.ResolveTask(strconv.FormatInt(id, 10))
		if task == nil {
			continue
		}
		_, in, allowed := findingProvenanceInTask(task, f.TaskID)
		if !allowed {
			continue
		}
		if !in {
			return nil // the finding belongs to this caller task
		}
		inherited = true
	}
	if inherited {
		return errors.New("findings inherited from another task are read-only; update the report in the source task")
	}
	return fmt.Errorf("the current task cannot update finding %d: it belongs to another task", f.ID)
}

// findingAdminTaskIDsSetting lists task ids the operator granted cross-task
// finding administration (verification sweeps): read bound traffic, update
// reports/verification, change severity/status, delete duplicates — findings
// only, never panel auth, companies, scope or settings.
const findingAdminTaskIDsSetting = "finding_admin_task_ids"

func (s *Server) callerIsFindingAdmin(ctx context.Context) bool {
	raw, ok, err := s.m.pg.GetSetting(findingAdminTaskIDsSetting)
	if err != nil || !ok {
		return false
	}
	granted := map[int64]bool{}
	for _, part := range strings.Split(raw, ",") {
		if id, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64); err == nil && id > 0 {
			granted[id] = true
		}
	}
	for _, id := range findingCallerTaskIDs(ctx) {
		if granted[id] {
			return true
		}
	}
	return false
}

// toolFindingAdmin is the scoped cross-task finding administration tool for
// operator-granted verification tasks (see findingAdminTaskIDsSetting).
// Verified status is deliberately not settable here: it only comes from
// update_finding_report with POE>=3 and verbatim evidence quotes.
func (s *Server) toolFindingAdmin() actool.CoreTool {
	return wrTool("finding_admin",
		"Cross-task finding administration for operator-granted verification tasks only. Actions: set_severity, set_status, set_verification (unverified/false_positive/blocked/not_assessed only — verified requires update_finding_report with poe_level>=3 and exact evidence_quotes), rename, delete (duplicates/false positives; reason required). finding_id is the standalone findings-table id from list_task_findings. Every action requires a reason citing the evidence checked.",
		objSchema(map[string]any{
			"action":     map[string]any{"type": "string", "enum": []any{"set_severity", "set_status", "set_verification", "rename", "delete"}},
			"finding_id": map[string]any{"type": "integer", "description": "standalone findings-table id"},
			"value":      strParam("new severity/status/verification/name depending on action"),
			"poe_level":  map[string]any{"type": "integer", "description": "0-4, for set_verification"},
			"reason":     strParam("why, citing evidence checked"),
		}, "action", "finding_id", "reason"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			if !s.callerIsFindingAdmin(ctx) {
				return actool.Errorf("finding_admin requires an operator-granted verification task (setting finding_admin_task_ids); this task is not granted"), nil
			}
			var a struct {
				Action    string          `json:"action"`
				FindingID json.RawMessage `json:"finding_id"`
				Value     string          `json:"value"`
				PoELevel  *int            `json:"poe_level"`
				Reason    string          `json:"reason"`
			}
			if err := json.Unmarshal(raw, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			id := parseProfileID(a.FindingID)
			if id <= 0 {
				return actool.Errorf("invalid finding_id"), nil
			}
			if strings.TrimSpace(a.Reason) == "" {
				return actool.Errorf("reason is required"), nil
			}
			f, err := s.m.pg.GetFinding(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if f == nil {
				return actool.Errorf(fmt.Sprintf("finding %d not found", id)), nil
			}
			before := fmt.Sprintf("severity=%s status=%s verification=%s name=%q", f.Severity, f.Status, f.VerificationStatus, f.Name)
			switch a.Action {
			case "set_severity":
				if !db.ValidSeverity(a.Value) {
					return actool.Errorf("bad severity: " + a.Value), nil
				}
				// Severity gate: raising to high/critical requires verified
				// proof already on the finding (POE>=3 + verbatim quotes via
				// update_finding_report). Downgrades are always allowed.
				if (a.Value == db.SeverityHigh || a.Value == db.SeverityCritical) && f.VerificationStatus != db.VerificationVerified {
					return actool.Errorf("severity gate: cannot set " + a.Value + " on an unverified finding (verification=" + f.VerificationStatus + "); high/critical requires verified proof — actual PII/auth-bypass/RCE/extraction data quoted verbatim from bound traffic via update_finding_report"), nil
				}
				if _, err := s.m.pg.SetFindingSeverity(id, a.Value); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			case "set_status":
				if !db.ValidFindingStatus(a.Value) {
					return actool.Errorf("bad status: " + a.Value), nil
				}
				// PatchFinding (not the low-level SetFindingStatus) so the
				// status-change notification and goal-reopening side
				// effects still run.
				if _, _, _, err := s.m.pg.PatchFinding(ctx, id, db.FindingPatch{Status: &a.Value}); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			case "set_verification":
				if a.Value == db.VerificationVerified {
					return actool.Errorf("verified cannot be set directly; use update_finding_report with poe_level>=3 and exact evidence_quotes from bound proof traffic"), nil
				}
				if !db.ValidVerificationStatus(a.Value) {
					return actool.Errorf("bad verification status: " + a.Value), nil
				}
				// Keep the severity gate's invariant in the other
				// direction too: a high/critical finding must not be
				// left unverified. Downgrade severity first.
				if f.Severity == db.SeverityHigh || f.Severity == db.SeverityCritical {
					return actool.Errorf("severity gate: finding is " + f.Severity + "; downgrade severity below high before setting verification to " + a.Value), nil
				}
				poe := 0
				if a.PoELevel != nil {
					poe = *a.PoELevel
				}
				if err := s.m.pg.SetFindingVerification(id, a.Value, poe, a.Reason); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			case "rename":
				name := strings.TrimSpace(a.Value)
				if name == "" {
					return actool.Errorf("rename requires a non-empty value"), nil
				}
				// No db.SetFindingName on main; PatchFinding mirrors the
				// name onto the exploration node payload.
				if _, found, _, err := s.m.pg.PatchFinding(ctx, id, db.FindingPatch{Name: &name}); err != nil {
					return actool.Errorf(err.Error()), nil
				} else if !found {
					return actool.Errorf(fmt.Sprintf("finding %d not found", id)), nil
				}
			case "delete":
				n, err := s.m.pg.DeleteFinding(id)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if n == 0 {
					return actool.Errorf(fmt.Sprintf("finding %d not found", id)), nil
				}
				return actool.Text(fmt.Sprintf("finding %d deleted (was %s) reason: %s", id, before, a.Reason)), nil
			default:
				return actool.Errorf("unknown action: " + a.Action), nil
			}
			after, _ := s.m.pg.GetFinding(id)
			afterStr := ""
			if after != nil {
				afterStr = fmt.Sprintf("severity=%s status=%s verification=%s name=%q", after.Severity, after.Status, after.VerificationStatus, after.Name)
			}
			return actool.Text(fmt.Sprintf("finding %d %s applied\nbefore: %s\nafter: %s\nreason: %s", id, a.Action, before, afterStr, a.Reason)), nil
		})
}

func (s *Server) toolBindFindingTraffic() actool.CoreTool {
	return wrTool("bind_finding_traffic", "Bind verified real HTTP traffic to an already-registered finding. finding_id is the standalone finding record ID; do not pass an exploration node ID. All refs in a batch succeed or fail together; duplicate refs do not overwrite existing notes. Binding marks any existing report as pending update; do not re-probe or create duplicate findings just to attach more evidence.",
		objSchema(map[string]any{"finding_id": strParam("standalone finding record ID, read from the finding_id field of list_task_findings / get_task_node_detail"), "traffic_refs": agent.HintTrafficSchema()}, "finding_id", "traffic_refs"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			on, err := readBoolSetting(s.m.pg, settingAgentTrafficBinding, defaultAgentTrafficBinding)
			if err != nil {
				log.Printf("[evidence] %v", err)
				return actool.Errorf("agent automatic traffic binding is unavailable: the setting could not be read"), nil
			}
			if !on {
				return actool.Errorf("agent automatic traffic binding is disabled; enable it in system settings, or bind manually on the page."), nil
			}
			var args struct {
				FindingID json.RawMessage `json:"finding_id"`
				Refs      []db.TrafficRef `json:"traffic_refs"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			id := parseProfileID(args.FindingID)
			if err := s.agentFindingTrafficAccess(ctx, id, true); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(args.Refs) == 0 {
				return actool.Errorf("binding requires at least one verified traffic_refs entry; no need to call this tool when there is no traffic"), nil
			}
			list, err := s.evidenceStore().Bind(ctx, id, args.Refs)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(trafficSummary(list))
		})
}
