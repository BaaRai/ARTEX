package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/internal/plugin/report"
	"github.com/Autumn-27/artex/internal/plugin/store"
)

func findingTools(d Deps) []Tool {
	return []Tool{
		{
			Name:  "finding_manage",
			Title: "Manage finding drafts",
			Description: "Create, update, read or list vulnerability drafts of the active project. A finding is only " +
				"marked verified_by_human after a person actually reproduced it; nothing here submits to a platform.",
			Schema: obj(map[string]any{
				"action":            enum("what to do", "create", "update", "get", "list"),
				"id":                intp("finding id (update/get)"),
				"title":             str("one-line vulnerability title"),
				"vuln_type":         str("vulnerability class, e.g. IDOR / SQLi / XSS"),
				"severity":          str("severity, e.g. low / medium / high / critical"),
				"target_url":        str("exact affected URL"),
				"feature_point":     str("business feature / module"),
				"repro_steps":       str("numbered reproduction steps"),
				"impact_proof":      str("what an attacker gains, with the concrete proof"),
				"remediation":       str("suggested fix"),
				"verified_by_human": boolp("true only after a person reproduced it"),
				"status":            str("workflow status, default draft"),
			}, "action"),
			Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
				var a struct {
					Action          string `json:"action"`
					ID              int64  `json:"id"`
					Title           string `json:"title"`
					VulnType        string `json:"vuln_type"`
					Severity        string `json:"severity"`
					TargetURL       string `json:"target_url"`
					FeaturePoint    string `json:"feature_point"`
					ReproSteps      string `json:"repro_steps"`
					ImpactProof     string `json:"impact_proof"`
					Remediation     string `json:"remediation"`
					VerifiedByHuman *bool  `json:"verified_by_human"`
					Status          string `json:"status"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				switch a.Action {
				case "create":
					p, err := activeProject(d)
					if err != nil {
						return "", err
					}
					if strings.TrimSpace(a.Title) == "" {
						return "", fmt.Errorf("title is required")
					}
					verified := a.VerifiedByHuman != nil && *a.VerifiedByHuman
					f, err := d.Store.CreateFinding(store.Finding{
						ProjectID: p.ID, Title: a.Title, VulnType: a.VulnType, Severity: a.Severity,
						TargetURL: a.TargetURL, FeaturePoint: a.FeaturePoint, ReproSteps: a.ReproSteps,
						ImpactProof: a.ImpactProof, Remediation: a.Remediation, VerifiedByHuman: verified, Status: a.Status,
					})
					if err != nil {
						return "", err
					}
					return jsonText(map[string]any{"finding": f})
				case "update":
					if a.ID == 0 {
						return "", fmt.Errorf("id is required")
					}
					f, err := d.Store.GetFinding(a.ID)
					if err != nil {
						return "", err
					}
					setIf(&f.Title, a.Title)
					setIf(&f.VulnType, a.VulnType)
					setIf(&f.Severity, a.Severity)
					setIf(&f.TargetURL, a.TargetURL)
					setIf(&f.FeaturePoint, a.FeaturePoint)
					setIf(&f.ReproSteps, a.ReproSteps)
					setIf(&f.ImpactProof, a.ImpactProof)
					setIf(&f.Remediation, a.Remediation)
					setIf(&f.Status, a.Status)
					if a.VerifiedByHuman != nil {
						f.VerifiedByHuman = *a.VerifiedByHuman
					}
					if err := d.Store.UpdateFinding(f); err != nil {
						return "", err
					}
					nf, err := d.Store.GetFinding(f.ID)
					if err != nil {
						return "", err
					}
					return jsonText(map[string]any{"finding": nf})
				case "get":
					f, err := d.Store.GetFinding(a.ID)
					if err != nil {
						return "", err
					}
					binds, err := d.Store.ListBindings(a.ID)
					if err != nil {
						return "", err
					}
					return jsonText(map[string]any{
						"finding": f, "bindings": binds, "missing_elements": report.Missing(f, binds),
					})
				case "list":
					p, err := activeProject(d)
					if err != nil {
						return "", err
					}
					findings, err := d.Store.ListFindings(p.ID)
					if err != nil {
						return "", err
					}
					return jsonText(map[string]any{"project": p.Name, "findings": findings})
				default:
					return "", fmt.Errorf("unknown action %q (create|update|get|list)", a.Action)
				}
			},
		},
		{
			Name:  "finding_bind_traffic",
			Title: "Bind evidence to finding",
			Description: "Tie a finding to a real recorded exchange with a verbatim quote. The quote must literally " +
				"exist in that exchange's request or response, otherwise the binding is rejected - this is the anti-" +
				"hallucination gate for evidence.",
			Schema: obj(map[string]any{
				"finding_id":     intp("finding id"),
				"exchange_id":    str("exchange id from traffic_search"),
				"role":           enum("evidence role", "repro", "proof", "baseline"),
				"verbatim_quote": str("exact substring of the request/response that proves the issue"),
			}, "finding_id", "exchange_id", "verbatim_quote"),
			Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
				var a struct {
					FindingID     int64  `json:"finding_id"`
					ExchangeID    string `json:"exchange_id"`
					Role          string `json:"role"`
					VerbatimQuote string `json:"verbatim_quote"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				if a.FindingID == 0 || strings.TrimSpace(a.ExchangeID) == "" {
					return "", fmt.Errorf("finding_id and exchange_id are required")
				}
				if strings.TrimSpace(a.VerbatimQuote) == "" {
					return "", fmt.Errorf("verbatim_quote is required: bind evidence, not an assertion")
				}
				if _, err := d.Store.GetFinding(a.FindingID); err != nil {
					return "", fmt.Errorf("finding %d: %w", a.FindingID, err)
				}
				req, resp, err := d.Traffic.Get(a.ExchangeID)
				if err != nil {
					return "", fmt.Errorf("exchange %q: %w", a.ExchangeID, err)
				}
				haystack := req + "\n" + resp
				if !strings.Contains(haystack, a.VerbatimQuote) {
					return "", fmt.Errorf("verbatim_quote does not appear literally in exchange %q; refusing to bind fabricated evidence", a.ExchangeID)
				}
				b, err := d.Store.BindTraffic(a.FindingID, a.ExchangeID, a.Role, a.VerbatimQuote)
				if err != nil {
					return "", err
				}
				return jsonText(map[string]any{"binding": b, "verified": true})
			},
		},
		{
			Name:     "report_export_src",
			Title:    "Export SRC report draft",
			ReadOnly: true, Idempotent: true,
			Description: "Render a Markdown SRC report draft for a finding: redacted evidence from every bound exchange, " +
				"the six required elements, and a checklist of what is still missing. Never submits anything.",
			Schema: obj(map[string]any{
				"finding_id": intp("finding id"),
				"out_path":   str("optional file path; when omitted the Markdown is returned inline"),
			}, "finding_id"),
			Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
				var a struct {
					FindingID int64  `json:"finding_id"`
					OutPath   string `json:"out_path"`
				}
				if err := decodeArgs(raw, &a); err != nil {
					return "", err
				}
				f, err := d.Store.GetFinding(a.FindingID)
				if err != nil {
					return "", err
				}
				binds, err := d.Store.ListBindings(a.FindingID)
				if err != nil {
					return "", err
				}
				exchanges := map[string]report.Exchange{}
				for _, b := range binds {
					req, resp, err := d.Traffic.Get(b.ExchangeID)
					if err != nil {
						continue // missing exchange is reported in the draft
					}
					exchanges[b.ExchangeID] = report.Exchange{ID: b.ExchangeID, Request: req, Response: resp}
				}
				md := report.Render(f, binds, exchanges)
				missing := report.Missing(f, binds)
				if strings.TrimSpace(a.OutPath) == "" {
					return md, nil
				}
				if err := os.MkdirAll(filepath.Dir(a.OutPath), 0o755); err != nil {
					return "", err
				}
				if err := os.WriteFile(a.OutPath, []byte(md), 0o600); err != nil {
					return "", err
				}
				return jsonText(map[string]any{"path": a.OutPath, "bytes": len(md), "missing_elements": missing})
			},
		},
	}
}

// setIf only overwrites when the caller supplied a value.
func setIf(dst *string, v string) {
	if v != "" {
		*dst = v
	}
}
