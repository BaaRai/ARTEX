package bugbounty

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type Program struct {
	Key              string  `json:"key"`
	Name             string  `json:"name"`
	Platform         string  `json:"platform"`
	Model            string  `json:"model"`
	Status           string  `json:"status"`
	SafeHarbor       string  `json:"safe_harbor"`
	DisclosurePolicy string  `json:"disclosure_policy"`
	Currency         string  `json:"currency"`
	MinBounty        float64 `json:"min_bounty"`
	MaxBounty        float64 `json:"max_bounty"`
	Source           string  `json:"source"`
}

type ScopeAsset struct {
	ID          int64  `json:"id"`
	TaskID      int64  `json:"task_id"`
	ProgramKey  string `json:"program_key"`
	Asset       string `json:"asset"`
	AssetType   string `json:"asset_type"`
	Status      string `json:"status"`
	MaxSeverity string `json:"max_severity"`
	Notes       string `json:"notes"`
	Source      string `json:"source"`
	CreatedAt   string `json:"created_at"`
}

type Report struct {
	ID                int64   `json:"id"`
	TaskID            int64   `json:"task_id"`
	ReportKey         string  `json:"report_key"`
	ProgramKey        string  `json:"program_key"`
	Title             string  `json:"title"`
	Category          string  `json:"category"`
	Severity          string  `json:"severity"`
	Status            string  `json:"status"`
	TriageState       string  `json:"triage_state"`
	InformationTier   string  `json:"information_tier"`
	ActionCriticality string  `json:"action_criticality"`
	DomainTier        string  `json:"domain_tier"`
	DisclosureState   string  `json:"disclosure_state"`
	BountyAmount      float64 `json:"bounty_amount"`
	Confidence        float64 `json:"confidence"`
	Source            string  `json:"source"`
	CreatedAt         string  `json:"created_at"`
}

type RewardTier struct {
	Code              string  `json:"code"`
	Label             string  `json:"label"`
	Category          string  `json:"category"`
	DomainTier        string  `json:"domain_tier"`
	InformationTier   string  `json:"information_tier"`
	ActionCriticality string  `json:"action_criticality"`
	MinAmount         float64 `json:"min_amount"`
	MaxAmount         float64 `json:"max_amount"`
	Source            string  `json:"source"`
}

type Store interface {
	ListPrograms(taskID int64) ([]Program, error)
	ListRewards() ([]RewardTier, error)
	SaveScopeAsset(*ScopeAsset) (int64, error)
	ListScopeAssets(taskID int64, programKey string) ([]ScopeAsset, error)
	SaveReport(*Report) (int64, error)
	ListReports(taskID int64, programKey string) ([]Report, error)
	UpdateReportTriage(taskID int64, reportKey, status, triageState string) error
	AwardReport(taskID int64, reportKey string, amount float64) error
	SetDisclosure(taskID int64, reportKey, state string) error
}

type Engine struct {
	Store Store
}

type taskIDKey struct{}

func WithTaskID(ctx context.Context, id int64) context.Context {
	return context.WithValue(ctx, taskIDKey{}, id)
}

func taskIDFrom(ctx context.Context, _ int64) int64 {
	if v, ok := ctx.Value(taskIDKey{}).(int64); ok && v > 0 {
		return v
	}
	return 0
}

func New(store Store) *Engine {
	return &Engine{Store: store}
}

var moduleKeys = []string{
	"programs", "scope", "reports", "hackerone", "google-vrp", "triage", "bounties", "disclosure",
}

var severities = map[string]bool{"none": true, "low": true, "medium": true, "high": true, "critical": true}
var scopeStatuses = map[string]bool{"in_scope": true, "out_of_scope": true, "bounty_eligible": true, "bounty_excluded": true}
var triageStates = map[string]bool{"untriaged": true, "triaged": true, "validated": true, "invalid": true, "duplicate": true, "informative": true}
var reportStatuses = map[string]bool{"new": true, "triaged": true, "validated": true, "resolved": true, "closed": true, "bounty_awarded": true, "informative": true, "duplicate": true, "not_applicable": true}
var disclosureStates = map[string]bool{"private": true, "requested": true, "approved": true, "full": true, "limited": true, "denied": true}
var assetTypes = map[string]bool{"web": true, "api": true, "mobile": true, "ai": true, "infrastructure": true, "other": true}
var reportCategories = map[string]bool{"other": true, "xss": true, "sqli": true, "ssrf": true, "idor": true, "auth": true, "rce": true, "csrf": true, "xxe": true, "ssti": true, "race": true, "deserialization": true, "business_logic": true, "information_disclosure": true}
var informationTiers = map[string]bool{"": true, "IT0": true, "IT1": true, "IT2": true}
var actionCriticalities = map[string]bool{"": true, "critical": true, "impactful": true, "moderate": true}
var domainTiers = map[string]bool{"": true, "T0": true, "T1": true, "T2": true, "T3A": true, "T3B": true}

func normalize(value, fallback string, allowed map[string]bool) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return fallback
	}
	if allowed == nil || allowed[value] {
		return value
	}
	return value
}

func validateEnum(field, value string, allowed map[string]bool) error {
	if allowed != nil && !allowed[value] {
		return fmt.Errorf("%s must be one of the supported values, got %q", field, value)
	}
	return nil
}

func requireTaskID(ctx context.Context) (int64, error) {
	id := taskIDFrom(ctx, 0)
	if id <= 0 {
		return 0, fmt.Errorf("bug bounty operation requires a trusted task context")
	}
	return id, nil
}

func clampConfidence(value float64) float64 {
	if value < 0 {
		return 0
	}
	if value > 1 {
		return 1
	}
	return value
}

func bbTool(name, desc string, schema map[string]any, readOnly bool, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Prompt: desc, Schema: schema,
		ReadOnly:   func(json.RawMessage) bool { return readOnly },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, raw)
		},
	})
}

func bbSchema(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		req := make([]any, len(required))
		for i, r := range required {
			req[i] = r
		}
		m["required"] = req
	}
	return m
}

func bbStr(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func bbNum(desc string) map[string]any {
	return map[string]any{"type": "number", "description": desc}
}

func bbInt(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func bbBool(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

func bbJSON(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

func (e *Engine) Tools() []actool.CoreTool {
	return []actool.CoreTool{
		e.toolCatalog(), e.toolRewardTiers(), e.toolScopeAdd(), e.toolScopeList(),
		e.toolReportRecord(), e.toolReportList(), e.toolReportTriage(),
		e.toolReportAward(), e.toolDisclosureSet(),
	}
}

type ToolMeta struct {
	Name   string         `json:"name"`
	Desc   string         `json:"description"`
	Schema map[string]any `json:"schema"`
}

func ToolMetas() []ToolMeta {
	out := []ToolMeta{}
	for _, tool := range New(nil).Tools() {
		out = append(out, ToolMeta{Name: tool.Name(), Desc: tool.Description(), Schema: tool.InputSchema()})
	}
	return out
}

func (e *Engine) toolCatalog() actool.CoreTool {
	return bbTool("bugbounty_catalog",
		"List Bug Bounty modules, HackerOne and Google VRP program models, and Google VRP reward tiers.",
		bbSchema(map[string]any{}), true,
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			programs := []Program{}
			rewards := []RewardTier{}
			if e.Store != nil {
				var err error
				if programs, err = e.Store.ListPrograms(taskIDFrom(ctx, 0)); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if rewards, err = e.Store.ListRewards(); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			return bbJSON(map[string]any{
				"modules": moduleKeys, "programs": programs, "reward_tiers": rewards,
			})
		})
}

func (e *Engine) toolRewardTiers() actool.CoreTool {
	return bbTool("bugbounty_reward_tiers",
		"List Google VRP reward tiers by category, domain tier, information tier and action criticality.",
		bbSchema(map[string]any{"category": bbStr("optional category filter: server or client")}), true,
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				Category string `json:"category"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Store == nil {
				return bbJSON(map[string]any{"reward_tiers": []RewardTier{}})
			}
			tiers, err := e.Store.ListRewards()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if args.Category != "" {
				filtered := []RewardTier{}
				for _, tier := range tiers {
					if strings.EqualFold(tier.Category, args.Category) {
						filtered = append(filtered, tier)
					}
				}
				tiers = filtered
			}
			return bbJSON(map[string]any{"reward_tiers": tiers})
		})
}

func (e *Engine) toolScopeAdd() actool.CoreTool {
	return bbTool("bugbounty_scope_add",
		"Add or update a Bug Bounty scope asset for the current task. Requires confirm=true.",
		bbSchema(map[string]any{
			"task_id":      bbInt("task id; defaults to the current run context"),
			"program_key":  bbStr("program key from bugbounty_catalog"),
			"asset":        bbStr("asset identifier, domain, app or system"),
			"asset_type":   bbStr("asset type: web, api, mobile, ai, infrastructure or other"),
			"status":       bbStr("in_scope, out_of_scope, bounty_eligible or bounty_excluded"),
			"max_severity": bbStr("maximum severity for this asset"),
			"notes":        bbStr("scope notes"),
			"source":       bbStr("evidence source"),
			"confirm":      bbBool("must be true to persist the scope asset"),
		}, "program_key", "asset"), false,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID      int64  `json:"task_id"`
				ProgramKey  string `json:"program_key"`
				Asset       string `json:"asset"`
				AssetType   string `json:"asset_type"`
				Status      string `json:"status"`
				MaxSeverity string `json:"max_severity"`
				Notes       string `json:"notes"`
				Source      string `json:"source"`
				Confirm     bool   `json:"confirm"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			asset := &ScopeAsset{
				TaskID: taskIDFrom(ctx, args.TaskID), ProgramKey: strings.ToLower(strings.TrimSpace(args.ProgramKey)),
				Asset: strings.TrimSpace(args.Asset), AssetType: normalize(args.AssetType, "web", nil),
				Status: normalize(args.Status, "in_scope", scopeStatuses), MaxSeverity: normalize(args.MaxSeverity, "critical", severities),
				Notes: args.Notes, Source: normalize(args.Source, "artex", nil),
			}
			taskID, err := requireTaskID(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			asset.TaskID = taskID
			for field, item := range map[string]struct {
				value   string
				allowed map[string]bool
			}{
				"asset_type": {asset.AssetType, assetTypes}, "status": {asset.Status, scopeStatuses}, "max_severity": {asset.MaxSeverity, severities},
			} {
				if err := validateEnum(field, item.value, item.allowed); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			if asset.ProgramKey == "" || asset.Asset == "" {
				return actool.Errorf("program_key and asset are required"), nil
			}
			if !args.Confirm {
				return bbJSON(map[string]any{"preview": true, "scope": asset, "message": "set confirm=true to persist this scope asset"})
			}
			if e.Store == nil {
				return actool.Errorf("bug bounty store is not configured"), nil
			}
			id, err := e.Store.SaveScopeAsset(asset)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			asset.ID = id
			return bbJSON(map[string]any{"scope": asset})
		})
}

func (e *Engine) toolScopeList() actool.CoreTool {
	return bbTool("bugbounty_scope_list",
		"List Bug Bounty scope assets for the current task.",
		bbSchema(map[string]any{
			"task_id":     bbInt("task id; defaults to the current run context"),
			"program_key": bbStr("optional program key filter"),
		}), true,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID     int64  `json:"task_id"`
				ProgramKey string `json:"program_key"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			taskID, err := requireTaskID(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Store == nil {
				return bbJSON(map[string]any{"scope": []ScopeAsset{}})
			}
			assets, err := e.Store.ListScopeAssets(taskID, strings.ToLower(strings.TrimSpace(args.ProgramKey)))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return bbJSON(map[string]any{"scope": assets})
		})
}

func (e *Engine) toolReportRecord() actool.CoreTool {
	return bbTool("bugbounty_report_record",
		"Record a Bug Bounty report in the current task. Requires confirm=true.",
		bbSchema(map[string]any{
			"task_id":            bbInt("task id; defaults to the current run context"),
			"report_key":         bbStr("unique report key for this task"),
			"program_key":        bbStr("program key from bugbounty_catalog"),
			"title":              bbStr("short report title"),
			"category":           bbStr("vulnerability category"),
			"severity":           bbStr("none, low, medium, high or critical"),
			"status":             bbStr("new, triaged, validated, resolved, closed or bounty_awarded"),
			"triage_state":       bbStr("untriaged, triaged, validated, invalid, duplicate or informative"),
			"information_tier":   bbStr("Google VRP IT0, IT1 or IT2"),
			"action_criticality": bbStr("Google VRP critical, impactful or moderate"),
			"domain_tier":        bbStr("Google VRP T0, T1, T2, T3a or T3b"),
			"disclosure_state":   bbStr("private, requested, approved, full, limited or denied"),
			"bounty_amount":      bbNum("awarded bounty amount"),
			"confidence":         bbNum("confidence from 0 to 1"),
			"source":             bbStr("evidence source"),
			"confirm":            bbBool("must be true to persist the report"),
		}, "report_key", "program_key", "title", "category"), false,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID            int64   `json:"task_id"`
				ReportKey         string  `json:"report_key"`
				ProgramKey        string  `json:"program_key"`
				Title             string  `json:"title"`
				Category          string  `json:"category"`
				Severity          string  `json:"severity"`
				Status            string  `json:"status"`
				TriageState       string  `json:"triage_state"`
				InformationTier   string  `json:"information_tier"`
				ActionCriticality string  `json:"action_criticality"`
				DomainTier        string  `json:"domain_tier"`
				DisclosureState   string  `json:"disclosure_state"`
				BountyAmount      float64 `json:"bounty_amount"`
				Confidence        float64 `json:"confidence"`
				Source            string  `json:"source"`
				Confirm           bool    `json:"confirm"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report := &Report{
				TaskID: taskIDFrom(ctx, args.TaskID), ReportKey: strings.ToLower(strings.TrimSpace(args.ReportKey)),
				ProgramKey: strings.ToLower(strings.TrimSpace(args.ProgramKey)), Title: strings.TrimSpace(args.Title),
				Category: normalize(args.Category, "other", nil), Severity: normalize(args.Severity, "none", severities),
				Status: normalize(args.Status, "new", reportStatuses), TriageState: normalize(args.TriageState, "untriaged", triageStates),
				InformationTier:   strings.ToUpper(strings.TrimSpace(args.InformationTier)),
				ActionCriticality: strings.ToLower(strings.TrimSpace(args.ActionCriticality)),
				DomainTier:        strings.ToUpper(strings.TrimSpace(args.DomainTier)),
				DisclosureState:   normalize(args.DisclosureState, "private", disclosureStates),
				BountyAmount:      args.BountyAmount, Confidence: clampConfidence(args.Confidence),
				Source: normalize(args.Source, "artex", nil),
			}
			taskID, err := requireTaskID(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report.TaskID = taskID
			for field, item := range map[string]struct {
				value   string
				allowed map[string]bool
			}{
				"category": {report.Category, reportCategories}, "severity": {report.Severity, severities},
				"status": {report.Status, reportStatuses}, "triage_state": {report.TriageState, triageStates},
				"disclosure_state": {report.DisclosureState, disclosureStates},
			} {
				if err := validateEnum(field, item.value, item.allowed); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			if err := validateEnum("information_tier", report.InformationTier, informationTiers); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := validateEnum("action_criticality", report.ActionCriticality, actionCriticalities); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := validateEnum("domain_tier", report.DomainTier, domainTiers); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if report.ReportKey == "" || report.ProgramKey == "" || report.Title == "" {
				return actool.Errorf("report_key, program_key and title are required"), nil
			}
			if !args.Confirm {
				return bbJSON(map[string]any{"preview": true, "report": report, "message": "set confirm=true to persist this report"})
			}
			if e.Store == nil {
				return actool.Errorf("bug bounty store is not configured"), nil
			}
			id, err := e.Store.SaveReport(report)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report.ID = id
			return bbJSON(map[string]any{"report": report})
		})
}

func (e *Engine) toolReportList() actool.CoreTool {
	return bbTool("bugbounty_report_list",
		"List Bug Bounty reports for the current task.",
		bbSchema(map[string]any{
			"task_id":     bbInt("task id; defaults to the current run context"),
			"program_key": bbStr("optional program key filter"),
		}), true,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID     int64  `json:"task_id"`
				ProgramKey string `json:"program_key"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			taskID, err := requireTaskID(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if e.Store == nil {
				return bbJSON(map[string]any{"reports": []Report{}})
			}
			reports, err := e.Store.ListReports(taskID, strings.ToLower(strings.TrimSpace(args.ProgramKey)))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return bbJSON(map[string]any{"reports": reports})
		})
}

func (e *Engine) toolReportTriage() actool.CoreTool {
	return bbTool("bugbounty_report_triage",
		"Update triage state and report status for a Bug Bounty report. Requires confirm=true.",
		bbSchema(map[string]any{
			"task_id":      bbInt("task id; defaults to the current run context"),
			"report_key":   bbStr("report key"),
			"status":       bbStr("new, triaged, validated, resolved, closed or bounty_awarded"),
			"triage_state": bbStr("untriaged, triaged, validated, invalid, duplicate or informative"),
			"confirm":      bbBool("must be true to update the report"),
		}, "report_key", "status", "triage_state"), false,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID      int64  `json:"task_id"`
				ReportKey   string `json:"report_key"`
				Status      string `json:"status"`
				TriageState string `json:"triage_state"`
				Confirm     bool   `json:"confirm"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			taskID, err := requireTaskID(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			status := normalize(args.Status, "triaged", reportStatuses)
			triageState := normalize(args.TriageState, "triaged", triageStates)
			if err := validateEnum("status", status, reportStatuses); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := validateEnum("triage_state", triageState, triageStates); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			reportKey := strings.ToLower(strings.TrimSpace(args.ReportKey))
			if reportKey == "" {
				return actool.Errorf("report_key is required"), nil
			}
			if !args.Confirm {
				return bbJSON(map[string]any{"preview": true, "report_key": reportKey, "status": status, "triage_state": triageState})
			}
			if e.Store == nil {
				return actool.Errorf("bug bounty store is not configured"), nil
			}
			if err := e.Store.UpdateReportTriage(taskID, reportKey, status, triageState); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return bbJSON(map[string]any{"updated": true, "report_key": reportKey, "status": status, "triage_state": triageState})
		})
}

func (e *Engine) toolReportAward() actool.CoreTool {
	return bbTool("bugbounty_report_award",
		"Set the awarded bounty for a Bug Bounty report. Requires confirm=true.",
		bbSchema(map[string]any{
			"task_id":    bbInt("task id; defaults to the current run context"),
			"report_key": bbStr("report key"),
			"amount":     bbNum("bounty amount"),
			"confirm":    bbBool("must be true to set the award"),
		}, "report_key", "amount"), false,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID    int64   `json:"task_id"`
				ReportKey string  `json:"report_key"`
				Amount    float64 `json:"amount"`
				Confirm   bool    `json:"confirm"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			taskID, err := requireTaskID(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			reportKey := strings.ToLower(strings.TrimSpace(args.ReportKey))
			if reportKey == "" || args.Amount < 0 {
				return actool.Errorf("report_key and a non-negative amount are required"), nil
			}
			if !args.Confirm {
				return bbJSON(map[string]any{"preview": true, "report_key": reportKey, "amount": args.Amount})
			}
			if e.Store == nil {
				return actool.Errorf("bug bounty store is not configured"), nil
			}
			if err := e.Store.AwardReport(taskID, reportKey, args.Amount); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return bbJSON(map[string]any{"updated": true, "report_key": reportKey, "amount": args.Amount})
		})
}

func (e *Engine) toolDisclosureSet() actool.CoreTool {
	return bbTool("bugbounty_disclosure_set",
		"Set coordinated disclosure state for a Bug Bounty report. Requires confirm=true.",
		bbSchema(map[string]any{
			"task_id":    bbInt("task id; defaults to the current run context"),
			"report_key": bbStr("report key"),
			"state":      bbStr("private, requested, approved, full, limited or denied"),
			"confirm":    bbBool("must be true to update disclosure state"),
		}, "report_key", "state"), false,
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID    int64  `json:"task_id"`
				ReportKey string `json:"report_key"`
				State     string `json:"state"`
				Confirm   bool   `json:"confirm"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			taskID, err := requireTaskID(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			reportKey := strings.ToLower(strings.TrimSpace(args.ReportKey))
			state := normalize(args.State, "private", disclosureStates)
			if err := validateEnum("disclosure_state", state, disclosureStates); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if reportKey == "" {
				return actool.Errorf("report_key is required"), nil
			}
			if !args.Confirm {
				return bbJSON(map[string]any{"preview": true, "report_key": reportKey, "disclosure_state": state})
			}
			if e.Store == nil {
				return actool.Errorf("bug bounty store is not configured"), nil
			}
			if err := e.Store.SetDisclosure(taskID, reportKey, state); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return bbJSON(map[string]any{"updated": true, "report_key": reportKey, "disclosure_state": state})
		})
}
