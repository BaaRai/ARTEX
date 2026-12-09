package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// WorkerFullOverviewEnv restores the legacy full-graph worker launch overview
// when set to 1/true/on/yes, allowing direct A/B comparison against the
// default intent-scoped projection.
const WorkerFullOverviewEnv = "ARTEX_WORKER_FULL_OVERVIEW"

func workerFullOverviewEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(WorkerFullOverviewEnv))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

const (
	workerProjectionMaxFacts      = 12
	workerProjectionMaxFindings   = 8
	workerProjectionFallbackFacts = 5
	workerProjectionMaxHints      = 10
)

// WorkerIntentProjection is the host- and lineage-scoped subgraph delivered to
// a worker at launch in place of the full task graph_overview, bounding
// long-horizon context growth while keeping graph_overview and list_facts
// available as pull tools.
type WorkerIntentProjection struct {
	IntentID          int64            `json:"intent_id"`
	TargetHosts       []string         `json:"target_hosts,omitempty"`
	TargetFacts       []map[string]any `json:"target_facts"`
	TargetFindings    []map[string]any `json:"target_findings"`
	TargetCredentials []map[string]any `json:"target_credentials,omitempty"`
	ActiveHints       []map[string]any `json:"active_hints,omitempty"`
	OmittedFacts      int              `json:"omitted_facts,omitempty"`
	OmittedFindings   int              `json:"omitted_findings,omitempty"`
}

func (t *ToolSet) extractIntentHostsFromNode(intent *db.Node) []string {
	if intent == nil {
		return nil
	}
	var payload struct {
		Summary  string            `json:"summary"`
		AssetIDs []json.RawMessage `json:"asset_ids"`
	}
	_ = json.Unmarshal(intent.Payload, &payload)
	hosts := t.extractIntentTargetHosts(intentItem{
		Summary:  payload.Summary,
		AssetIDs: payload.AssetIDs,
	})
	if len(hosts) == 0 && payload.Summary != "" {
		// Also pick up bare host-like tokens from payload.summary (e.g. "api.example.com/v1").
		for _, tok := range strings.Fields(payload.Summary) {
			tok = strings.Trim(tok, ".,;:'\"()[]{}")
			if strings.Contains(tok, "://") {
				if u, err := url.Parse(tok); err == nil && u.Hostname() != "" {
					h := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
					if !containsStr(hosts, h) {
						hosts = append(hosts, h)
					}
				}
			}
		}
	}
	return hosts
}

func containsStr(slice []string, want string) bool {
	for _, s := range slice {
		if s == want {
			return true
		}
	}
	return false
}

func hostMatchesText(hosts []string, text string) bool {
	if len(hosts) == 0 || text == "" {
		return false
	}
	lower := strings.ToLower(text)
	for _, h := range hosts {
		if h != "" && strings.Contains(lower, h) {
			return true
		}
	}
	return false
}

func (t *ToolSet) buildWorkerIntentProjection(ctx context.Context, intent *db.Node) WorkerIntentProjection {
	proj := WorkerIntentProjection{
		TargetFacts:    []map[string]any{},
		TargetFindings: []map[string]any{},
	}
	if intent != nil {
		proj.IntentID = intent.ID
		proj.TargetHosts = t.extractIntentHostsFromNode(intent)
	}
	if t.ts == nil {
		return proj
	}

	// Collect explicitly linked parent/reference node IDs for this intent so
	// upstream lineage facts are always retained regardless of host string match.
	refSet := map[int64]bool{}
	if intent != nil && intent.ID > 0 {
		if ids, _, _, err := t.ts.IntentReferenceIDs(ctx, intent.ID, 0, 32); err == nil {
			for _, id := range ids {
				refSet[id] = true
			}
		}
	}

	// 1. Facts: prioritize lineage refs, target-host gate_constant facts, and
	// target-host facts. When no target hosts can be extracted, fall back to a
	// small bounded window of the latest facts.
	if facts, err := t.ts.ListByKind(db.KindFact, 200); err == nil {
		var lineage, gateConsts, hostMatched, fallback []map[string]any
		omitted := 0
		for _, f := range facts {
			if f.State == "origin" {
				continue
			}
			if _, ok := isHypothesisNode(f); ok {
				continue
			}
			if _, ok := isCapabilityNode(f); ok {
				continue
			}
			cf := compactFact(f)
			if refSet[f.ID] {
				lineage = append(lineage, cf)
				continue
			}
			if gc, ok := isGateConstantNode(f); ok {
				if len(proj.TargetHosts) == 0 || hostMatchesText(proj.TargetHosts, gc.Host+" "+gc.Path+" "+string(f.Payload)) {
					gateConsts = append(gateConsts, cf)
					continue
				}
				omitted++
				continue
			}
			if len(proj.TargetHosts) > 0 {
				if hostMatchesText(proj.TargetHosts, string(f.Payload)) {
					hostMatched = append(hostMatched, cf)
				} else {
					omitted++
				}
			} else if len(fallback) < workerProjectionFallbackFacts {
				fallback = append(fallback, cf)
			} else {
				omitted++
			}
		}
		appendCapped := func(dst, src []map[string]any, capN int) ([]map[string]any, int) {
			dropped := 0
			for _, item := range src {
				if len(dst) < capN {
					dst = append(dst, item)
				} else {
					dropped++
				}
			}
			return dst, dropped
		}
		var extraDrop int
		proj.TargetFacts, extraDrop = appendCapped(proj.TargetFacts, lineage, workerProjectionMaxFacts)
		omitted += extraDrop
		proj.TargetFacts, extraDrop = appendCapped(proj.TargetFacts, gateConsts, workerProjectionMaxFacts)
		omitted += extraDrop
		if len(proj.TargetHosts) > 0 {
			proj.TargetFacts, extraDrop = appendCapped(proj.TargetFacts, hostMatched, workerProjectionMaxFacts)
		} else {
			proj.TargetFacts, extraDrop = appendCapped(proj.TargetFacts, fallback, workerProjectionMaxFacts)
		}
		omitted += extraDrop
		proj.OmittedFacts = omitted
	}

	// 2. Findings: retain findings matching target hosts (or latest 5 if hostless)
	// so workers avoid filing duplicates on the same surface.
	if findings, err := t.ts.ListByKind(db.KindFinding, 100); err == nil {
		omitted := 0
		for _, fd := range findings {
			matched := len(proj.TargetHosts) == 0 || refSet[fd.ID] || hostMatchesText(proj.TargetHosts, string(fd.Payload))
			if !matched {
				omitted++
				continue
			}
			if len(proj.TargetFindings) < workerProjectionMaxFindings {
				proj.TargetFindings = append(proj.TargetFindings, compactFinding(fd))
			} else {
				omitted++
			}
		}
		proj.OmittedFindings = omitted
	}

	// 3. Active strategic hints from human/main agent (always small & high value).
	if hints, err := t.ts.ListByKind(db.KindHint, workerProjectionMaxHints); err == nil && len(hints) > 0 {
		for _, h := range hints {
			if h.State != "active" && h.State != "" {
				continue
			}
			proj.ActiveHints = append(proj.ActiveHints, compactNode(h))
		}
	}

	// 4. Target-host credentials (reusing taskCredentialOverview semantics).
	for _, c := range t.taskCredentialOverview() {
		dom, _ := c["domain"].(string)
		if len(proj.TargetHosts) > 0 && dom != "" && !hostMatchesText(proj.TargetHosts, dom) {
			continue
		}
		proj.TargetCredentials = append(proj.TargetCredentials, c)
	}

	return proj
}

// renderWorkerIntentProjection formats the intent-scoped subgraph projection
// for the worker's launch user message. All agent/target-derived content is
// framed inside env's data envelope (#124).
func renderWorkerIntentProjection(proj WorkerIntentProjection, env dataEnvelope) string {
	b, err := json.Marshal(proj)
	if err != nil {
		return ""
	}
	omissionNote := ""
	if proj.OmittedFacts > 0 || proj.OmittedFindings > 0 {
		omissionNote = fmt.Sprintf(" (%d unrelated-host fact(s) and %d finding(s) omitted; call graph_overview or list_facts if cross-host context is needed)", proj.OmittedFacts, proj.OmittedFindings)
	}
	return env.intro() +
		"\n\n[Intent-scoped context projection for AWARENESS ONLY - execute ONLY your assigned intent" + omissionNote + "]:\n" +
		env.wrap("intent_projection", string(b))
}
