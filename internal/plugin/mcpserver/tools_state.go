package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/internal/plugin/scope"
	"github.com/Autumn-27/artex/internal/plugin/store"
	"github.com/Autumn-27/artex/traffic"
)

func activeProject(d Deps) (store.Project, error) { return d.Store.ActiveProject() }

var scopeRuleTypes = []string{"allow_domain", "allow_url", "deny_domain", "deny_path", "ignored_vendor"}

func stateTools(d Deps) []Tool {
	return []Tool{
		// --- group B: project and scope compliance ---
		{
			Name:  "project_manage",
			Title: "Manage SRC projects",
			Description: "Create, list, switch or update local SRC project workspaces. Every project keeps its own scope " +
				"rules, assets and findings, so different vendors never mix. One project is active at a time.",
			Schema: obj(map[string]any{
				"action":       enum("what to do", "list", "create", "use", "update", "current"),
				"name":         str("project name (required for create/use/update)"),
				"program_type": enum("program kind", "exclusive_src", "public_src", "authorized_pentest"),
				"notes":        str("free-form notes (update replaces them)"),
			}, "action"),
			Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
				var a struct {
					Action      string `json:"action"`
					Name        string `json:"name"`
					ProgramType string `json:"program_type"`
					Notes       string `json:"notes"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				switch a.Action {
				case "list":
					projects, err := d.Store.ListProjects()
					if err != nil {
						return "", err
					}
					activeID := int64(0)
					if p, err := d.Store.ActiveProject(); err == nil {
						activeID = p.ID
					}
					type item struct {
						store.Project
						Active bool `json:"active"`
					}
					items := make([]item, 0, len(projects))
					for _, p := range projects {
						items = append(items, item{Project: p, Active: p.ID == activeID})
					}
					return jsonText(map[string]any{"projects": items})
				case "create":
					if strings.TrimSpace(a.Name) == "" {
						return "", fmt.Errorf("name is required")
					}
					p, err := d.Store.CreateProject(a.Name, a.ProgramType, a.Notes)
					if err != nil {
						return "", err
					}
					if err := d.Store.SetActiveProject(p.ID); err != nil {
						return "", err
					}
					return jsonText(map[string]any{"project": p, "active": true})
				case "use":
					p, err := d.Store.ProjectByName(a.Name)
					if err != nil {
						return "", fmt.Errorf("project %q: %w", a.Name, err)
					}
					if err := d.Store.SetActiveProject(p.ID); err != nil {
						return "", err
					}
					return jsonText(map[string]any{"project": p, "active": true})
				case "update":
					p, err := d.Store.ProjectByName(a.Name)
					if err != nil {
						return "", fmt.Errorf("project %q: %w", a.Name, err)
					}
					pt := a.ProgramType
					if pt == "" {
						pt = p.ProgramType
					}
					if err := d.Store.UpdateProject(p.ID, pt, a.Notes); err != nil {
						return "", err
					}
					np, err := d.Store.GetProject(p.ID)
					if err != nil {
						return "", err
					}
					return jsonText(map[string]any{"project": np})
				case "current":
					p, err := d.Store.ActiveProject()
					if err != nil {
						return "", err
					}
					return jsonText(map[string]any{"project": p})
				default:
					return "", fmt.Errorf("unknown action %q (list|create|use|update|current)", a.Action)
				}
			},
		},
		{
			Name:  "scope_manage",
			Title: "Manage project scope",
			Description: "Maintain the active project's authorization boundary: allow_domain / allow_url authorize, " +
				"deny_domain / deny_path forbid, ignored_vendor marks a vendor that does not accept reports. " +
				"Anything not explicitly allowed is out of scope.",
			Schema: obj(map[string]any{
				"action":    enum("what to do", "list", "add", "remove"),
				"rule_type": enum("rule kind", scopeRuleTypes...),
				"pattern":   str("domain (example.com), URL prefix (https://app.example.com/api) or path prefix (/admin)"),
				"reason":    str("why the rule exists (program policy, vendor note)"),
				"id":        intp("rule id for remove"),
			}, "action"),
			Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
				var a struct {
					Action   string `json:"action"`
					RuleType string `json:"rule_type"`
					Pattern  string `json:"pattern"`
					Reason   string `json:"reason"`
					ID       int64  `json:"id"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				p, err := activeProject(d)
				if err != nil {
					return "", err
				}
				switch a.Action {
				case "list":
					rules, err := d.Store.ListScopeRules(p.ID)
					if err != nil {
						return "", err
					}
					return jsonText(map[string]any{"project": p.Name, "rules": rules})
				case "add":
					if strings.TrimSpace(a.Pattern) == "" {
						return "", fmt.Errorf("pattern is required")
					}
					if !containsStr(scopeRuleTypes, a.RuleType) {
						return "", fmt.Errorf("rule_type must be one of %v", scopeRuleTypes)
					}
					r, err := d.Store.AddScopeRule(p.ID, a.RuleType, a.Pattern, a.Reason)
					if err != nil {
						return "", err
					}
					return jsonText(map[string]any{"rule": r})
				case "remove":
					n, err := d.Store.RemoveScopeRule(p.ID, a.ID, a.RuleType, a.Pattern)
					if err != nil {
						return "", err
					}
					return jsonText(map[string]any{"removed": n})
				default:
					return "", fmt.Errorf("unknown action %q (list|add|remove)", a.Action)
				}
			},
		},
		{
			Name:     "scope_check",
			Title:    "Check scope",
			ReadOnly: true, Idempotent: true,
			Description: "Check a URL or host against the active project's rules. Returns in_scope, out_of_scope or " +
				"ignored_vendor with the matching rule. Use it before touching any target.",
			Schema: obj(map[string]any{
				"url": str("target URL, host or host:port, e.g. https://api.example.com/login"),
			}, "url"),
			Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
				var a struct {
					URL string `json:"url"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				if strings.TrimSpace(a.URL) == "" {
					return "", fmt.Errorf("url is required")
				}
				p, err := activeProject(d)
				if err != nil {
					return "", err
				}
				rules, err := d.Store.ListScopeRules(p.ID)
				if err != nil {
					return "", err
				}
				verdict := scope.New(rules).Check(a.URL)
				return jsonText(map[string]any{"project": p.Name, "verdict": verdict})
			},
		},

		// --- group C: asset and coverage memory ---
		{
			Name:  "asset_sync_from_traffic",
			Title: "Sync assets from traffic",
			Description: "Extract in-scope hosts and API endpoint templates from recorded traffic into the active " +
				"project's asset ledger. Out-of-scope and ignored-vendor hosts are skipped.",
			Schema: obj(map[string]any{
				"max_pages": intp("pages of 500 exchanges per host, default 10"),
			}),
			Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
				var a struct {
					MaxPages int `json:"max_pages"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				if a.MaxPages <= 0 {
					a.MaxPages = 10
				}
				p, err := activeProject(d)
				if err != nil {
					return "", err
				}
				rules, err := d.Store.ListScopeRules(p.ID)
				if err != nil {
					return "", err
				}
				matcher := scope.New(rules)
				hosts, err := d.Traffic.Hosts()
				if err != nil {
					return "", err
				}
				skipped := map[string]int{}
				touched := 0
				for _, h := range hosts {
					verdict := matcher.Check("https://" + h.Host + "/")
					if verdict.Status != scope.InScope {
						skipped[verdict.Status]++
						continue
					}
					if _, err := d.Store.UpsertAsset(p.ID, "domain", h.Host, "traffic", "[]"); err != nil {
						return "", err
					}
					touched++
					for page := 0; page < a.MaxPages; page++ {
						rows, _, err := d.Traffic.Page(traffic.PageQuery{Hosts: []string{h.Host}, RespMin: -1, RespMax: -1}, page, 500)
						if err != nil {
							return "", err
						}
						for _, r := range rows {
							tmpl := r.URLTemplate
							if tmpl == "" {
								tmpl = r.Path
							}
							if tmpl == "" {
								continue
							}
							val := h.Host + tmpl
							if _, err := d.Store.UpsertAsset(p.ID, "endpoint", val, "traffic", "[]"); err != nil {
								return "", err
							}
							touched++
						}
						if len(rows) < 500 {
							break
						}
					}
				}
				return jsonText(map[string]any{
					"project": p.Name, "assets_touched": touched, "hosts_scanned": len(hosts),
					"skipped_by_scope": skipped,
				})
			},
		},
		{
			Name:  "asset_coverage",
			Title: "Asset coverage",
			Description: "List the active project's assets or mark one's testing state (new, reviewing, tested, " +
				"out_of_scope). Keeps track of what has been reviewed.",
			Schema: obj(map[string]any{
				"action":   enum("what to do", "list", "set"),
				"status":   enum("filter (list) or new state (set)", "new", "reviewing", "tested", "out_of_scope"),
				"asset_id": intp("asset id for set"),
			}, "action"),
			Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
				var a struct {
					Action  string `json:"action"`
					Status  string `json:"status"`
					AssetID int64  `json:"asset_id"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				p, err := activeProject(d)
				if err != nil {
					return "", err
				}
				switch a.Action {
				case "list":
					assets, err := d.Store.ListAssets(p.ID, a.Status)
					if err != nil {
						return "", err
					}
					counts := map[string]int{}
					for _, as := range assets {
						counts[as.Status]++
					}
					return jsonText(map[string]any{"project": p.Name, "assets": assets, "counts": counts})
				case "set":
					if a.AssetID == 0 || a.Status == "" {
						return "", fmt.Errorf("asset_id and status are required")
					}
					if err := d.Store.SetAssetStatus(a.AssetID, a.Status); err != nil {
						return "", err
					}
					return jsonText(map[string]any{"asset_id": a.AssetID, "status": a.Status})
				default:
					return "", fmt.Errorf("unknown action %q (list|set)", a.Action)
				}
			},
		},
	}
}

func containsStr(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}
