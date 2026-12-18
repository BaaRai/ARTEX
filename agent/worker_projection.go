package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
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
	workerProjectionMaxFacts             = 12
	workerProjectionMaxStateFacts        = workerProjectionMaxFacts / 2
	workerProjectionMaxFindings          = 8
	workerProjectionMaxFrontier          = 12
	workerProjectionMaxCapabilities      = 8
	workerProjectionFallbackFacts        = 5
	workerProjectionMaxDebriefItems      = 6
	workerProjectionDebriefIntentScanCap = 40
)

// ProjectedDebriefClaim is one bounded, redacted falsified hypothesis from a
// prior completed intent targeting the same host or asset.
type ProjectedDebriefClaim struct {
	IntentID    int64    `json:"intent_id"`
	Claim       string   `json:"claim"`
	Evidence    string   `json:"evidence,omitempty"`
	ExchangeIDs []string `json:"exchange_ids,omitempty"`
}

// ProjectedDebriefDelta is one bounded, redacted observed state delta from a
// prior completed intent targeting the same host or asset.
type ProjectedDebriefDelta struct {
	IntentID    int64    `json:"intent_id"`
	Delta       string   `json:"delta"`
	Field       string   `json:"field,omitempty"`
	Evidence    string   `json:"evidence,omitempty"`
	ExchangeIDs []string `json:"exchange_ids,omitempty"`
}

// WorkerIntentProjection is the host- and lineage-scoped subgraph delivered to
// a worker at launch in place of the full task graph overview, bounding
// long-horizon context growth without pointing workers at unbound planner
// graph tools.
type WorkerIntentProjection struct {
	IntentID             int64                   `json:"intent_id"`
	TargetHosts          []string                `json:"target_hosts,omitempty"`
	TargetFacts          []map[string]any        `json:"target_facts"`
	TargetFindings       []map[string]any        `json:"target_findings"`
	HeldCapabilities     []map[string]any        `json:"held_capabilities,omitempty"`
	FrontierCells        []db.FrontierCell       `json:"frontier_cells,omitempty"`
	PriorFalsifiedClaims []ProjectedDebriefClaim `json:"prior_falsified_claims,omitempty"`
	PriorObservedDeltas  []ProjectedDebriefDelta `json:"prior_observed_deltas,omitempty"`
	OmittedFacts         int                     `json:"omitted_facts,omitempty"`
	OmittedFindings      int                     `json:"omitted_findings,omitempty"`
	OmittedFrontierCells int                     `json:"omitted_frontier_cells,omitempty"`
	// TaskFields are the graph_overview fields that do not depend on the intent's
	// host (see overviewTaskFields). They are not part of the projection frame:
	// renderOverviewSections renders them, which keeps what the operator wrote
	// outside the data envelope as in the full overview.
	TaskFields map[string]any `json:"-"`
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

func assetIDsOverlap(anchors []int64, targetSet map[int64]struct{}) bool {
	if len(anchors) == 0 || len(targetSet) == 0 {
		return false
	}
	for _, id := range anchors {
		if _, ok := targetSet[id]; ok {
			return true
		}
	}
	return false
}

func hostsOverlap(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	for _, h := range a {
		if h != "" && containsStr(b, h) {
			return true
		}
	}
	return false
}

func isHostTokenChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' || b == '.'
}

// hostMatchesBoundary checks whether any target host appears in text bounded by
// non-hostname characters, preventing substring collisions such as matching
// api.alpha.test inside evil-api.alpha.test.
func hostMatchesBoundary(hosts []string, text string) bool {
	if len(hosts) == 0 || text == "" {
		return false
	}
	lower := strings.ToLower(text)
	for _, h := range hosts {
		if h == "" {
			continue
		}
		for idx := 0; idx < len(lower); {
			pos := strings.Index(lower[idx:], h)
			if pos < 0 {
				break
			}
			start := idx + pos
			end := start + len(h)
			leftOK := start == 0 || !isHostTokenChar(lower[start-1])
			rightOK := end == len(lower) || !isHostTokenChar(lower[end])
			if leftOK && rightOK {
				return true
			}
			idx = start + 1
		}
	}
	return false
}

var stateBearingFactRe = regexp.MustCompile(`(?i)\b(?:auth(?:enticat(?:ed|ion)|oriz(?:ed|ation))|credential(?:s)?|session(?:s)?|cookie(?:s)?|jwt|bearer|token(?:s)?|role(?:s)?|privilege(?:d|s)?|logged[\s_-]+in|login\s+succeed(?:ed|s)?|foothold|webshell|shell\s+(?:access|obtained|spawned)|rce|whoami|uid=[0-9]+|prerequisite(?:s)?|precondition(?:s)?|impersonat(?:e|ed|ion)|bypass(?:ed)?|escalat(?:ed|ion)|elevat(?:ed|ion)|access\s+(?:granted|obtained|confirmed|verified)|confirmed\s+delta|state\s+(?:change|delta|constraint)|api[\s_-]?key|csrf|ssh\s+(?:key|access|login)|account\s+takeover)\b`)

func payloadPositiveInt(v any) bool {
	switch n := v.(type) {
	case float64:
		return n > 0
	case int:
		return n > 0
	case int64:
		return n > 0
	case json.Number:
		iv, err := n.Int64()
		return err == nil && iv > 0
	case string:
		iv, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64)
		return err == nil && iv > 0
	default:
		return false
	}
}

// isStateBearingFact reports whether a target-scoped fact carries verified
// chain state (auth/session/role context, footholds, prerequisites, checkpoints,
// operator constraints, or finding links) that should be protected from
// eviction by high-volume recon facts. Untrusted target_response, dnslog,
// negative, and explicitly unverified facts are never promoted.
func isStateBearingFact(f *db.Node) bool {
	if f == nil || isInactiveChainNode(f) {
		return false
	}
	var p map[string]any
	if json.Unmarshal(f.Payload, &p) != nil || p == nil {
		return false
	}
	if subtype, _ := p["subtype"].(string); strings.TrimSpace(subtype) != "" {
		return false
	}
	if isUntrustedFactProvenance(f, p) {
		return false
	}
	prov, _ := p["provenance"].(string)
	prov = strings.ToLower(strings.TrimSpace(prov))
	if prov == factProvenanceUnverified {
		return false
	}
	outcome, _ := p["outcome"].(string)
	outcome = strings.ToLower(strings.TrimSpace(outcome))
	if outcome == "negative" {
		return false
	}
	if outcome == "verified" {
		return true
	}
	source, _ := p["source"].(string)
	source = strings.ToLower(strings.TrimSpace(source))
	if prov == factProvenanceOperator || source == factSourceOperatorInput {
		return true
	}
	if cp, _ := p["checkpoint"].(string); strings.TrimSpace(cp) != "" {
		return true
	}
	if rc, _ := p["revisit_condition"].(string); strings.TrimSpace(rc) != "" {
		return true
	}
	if f.FindingID > 0 || f.FindingNodeID > 0 || payloadPositiveInt(p["finding_id"]) || payloadPositiveInt(p["finding_node_id"]) {
		return true
	}
	conf, _ := p["confidence"].(string)
	conf = strings.ToLower(strings.TrimSpace(conf))
	if conf == "inferred" {
		return false
	}
	highTrust := prov == factProvenanceRecorded || conf == "observed" || f.Priority >= 7
	if !highTrust {
		return false
	}
	if f.Priority >= 7 {
		return true
	}
	summ, _ := p["summary"].(string)
	dim, _ := p["test_dimension"].(string)
	return stateBearingFactRe.MatchString(summ + " " + dim)
}

func sanitizeDebriefExchangeIDs(ids []string) []string {
	var clean []string
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if !debriefIDTokenRe.MatchString(id) {
			continue
		}
		clean = appendDebriefUnique(clean, id)
		if len(clean) >= debriefMaxIDs {
			break
		}
	}
	return clean
}

func (t *ToolSet) collectPriorHostDebriefs(currentIntentID int64, targetHosts []string, targetAssetSet map[int64]struct{}, anchoredNodes map[int64]bool) ([]ProjectedDebriefClaim, []ProjectedDebriefDelta) {
	if t.ts == nil || (len(targetHosts) == 0 && len(targetAssetSet) == 0) {
		return nil, nil
	}
	// NodesPage queries only this exploration (s.expID), preventing cross-task leakage.
	doneIntents, _, err := t.ts.NodesPage(db.NodeFilter{
		Kinds:  []string{db.KindIntent},
		States: []string{"done", "blocked", "exhausted"},
	}, 1, workerProjectionDebriefIntentScanCap)
	if err != nil || len(doneIntents) == 0 {
		return nil, nil
	}
	return projectPriorHostDebriefs(
		doneIntents,
		currentIntentID,
		targetHosts,
		targetAssetSet,
		anchoredNodes,
		t.extractIntentHostsFromNode,
		func(intentID int64) *Debrief {
			// withSources=false keeps activity lookup strictly within the current task.
			result, _, err := latestWorkerOutputActivity(t.ts, intentID, false)
			if err != nil || result == nil {
				return nil
			}
			return debriefFromMetadata(result.Metadata)
		},
	)
}

// projectPriorHostDebriefs selects bounded, redacted, host/asset-scoped
// falsified claims and observed deltas from prior completed intents. Separated
// from storage so host-scoping, deduplication, and redaction rules can be
// verified without a database.
func projectPriorHostDebriefs(
	doneIntents []*db.Node,
	currentIntentID int64,
	targetHosts []string,
	targetAssetSet map[int64]struct{},
	anchoredNodes map[int64]bool,
	extractHosts func(*db.Node) []string,
	loadDebrief func(int64) *Debrief,
) ([]ProjectedDebriefClaim, []ProjectedDebriefDelta) {
	if len(doneIntents) == 0 || loadDebrief == nil || (len(targetHosts) == 0 && len(targetAssetSet) == 0) {
		return nil, nil
	}

	var claims []ProjectedDebriefClaim
	var deltas []ProjectedDebriefDelta
	seenClaims := map[string]struct{}{}
	seenDeltas := map[string]struct{}{}

	for _, prior := range doneIntents {
		if len(claims) >= workerProjectionMaxDebriefItems && len(deltas) >= workerProjectionMaxDebriefItems {
			break
		}
		if prior == nil || prior.Inherited || (currentIntentID > 0 && prior.ID == currentIntentID) {
			continue
		}
		assetMatch := anchoredNodes[prior.ID] || assetIDsOverlap(prior.Anchors, targetAssetSet) || assetIDsOverlap(intentAssetIDs(prior), targetAssetSet)
		var priorHosts []string
		if extractHosts != nil {
			priorHosts = extractHosts(prior)
		}
		hostMatch := hostsOverlap(targetHosts, priorHosts)
		if !hostMatch && len(priorHosts) == 0 {
			hostMatch = hostMatchesBoundary(targetHosts, intentPayloadSummary(prior))
		}
		if !assetMatch && !hostMatch {
			continue
		}
		d := loadDebrief(prior.ID)
		if d == nil {
			continue
		}
		for _, c := range d.FalsifiedClaims {
			if len(claims) >= workerProjectionMaxDebriefItems {
				break
			}
			claimText := cleanDebriefText(c.Claim, debriefMaxText)
			if claimText == "" {
				continue
			}
			key := strings.ToLower(claimText)
			if _, dup := seenClaims[key]; dup {
				continue
			}
			seenClaims[key] = struct{}{}
			claims = append(claims, ProjectedDebriefClaim{
				IntentID:    prior.ID,
				Claim:       claimText,
				Evidence:    cleanDebriefText(c.Evidence, debriefMaxEvidence),
				ExchangeIDs: sanitizeDebriefExchangeIDs(c.ExchangeIDs),
			})
		}
		for _, delta := range d.ObservedDeltas {
			if len(deltas) >= workerProjectionMaxDebriefItems {
				break
			}
			deltaText := cleanDebriefText(delta.Delta, debriefMaxText)
			if deltaText == "" {
				continue
			}
			fieldText := cleanDebriefText(delta.Field, debriefMaxField)
			key := strings.ToLower(deltaText + "|" + fieldText)
			if _, dup := seenDeltas[key]; dup {
				continue
			}
			seenDeltas[key] = struct{}{}
			deltas = append(deltas, ProjectedDebriefDelta{
				IntentID:    prior.ID,
				Delta:       deltaText,
				Field:       fieldText,
				Evidence:    cleanDebriefText(delta.Evidence, debriefMaxEvidence),
				ExchangeIDs: sanitizeDebriefExchangeIDs(delta.ExchangeIDs),
			})
		}
	}
	return claims, deltas
}

// selectWorkerProjectionFacts partitions newest-first fact nodes into
// target-scoped TargetFacts (with reserved priority slots for verified
// state-bearing facts), cross-host HeldCapabilities, and an exact omitted
// count. Separated from storage for pure unit testing.
func selectWorkerProjectionFacts(
	facts []*db.Node,
	targetHosts []string,
	targetAssetSet map[int64]struct{},
	refSet map[int64]bool,
	anchoredNodes map[int64]bool,
) (targetFacts, heldCapabilities []map[string]any, omitted int) {
	targetFacts = []map[string]any{}
	hasTargetScope := len(targetHosts) > 0 || len(targetAssetSet) > 0

	type factEntry struct {
		id      int64
		compact map[string]any
	}
	var lineage, stateFacts, gateConsts, matched, fallback []factEntry
	for _, f := range facts {
		if f == nil || f.State == "origin" {
			continue
		}
		if _, ok := isHypothesisNode(f); ok {
			continue
		}
		if capNode, ok := isCapabilityNode(f); ok {
			if capNode.Status == "held" && len(heldCapabilities) < workerProjectionMaxCapabilities {
				heldCapabilities = append(heldCapabilities, compactHeldCapability(f, capNode))
			}
			continue
		}
		entry := factEntry{id: f.ID, compact: compactFact(f)}
		if refSet[f.ID] {
			lineage = append(lineage, entry)
			continue
		}
		assetHit := anchoredNodes[f.ID] || assetIDsOverlap(f.Anchors, targetAssetSet)
		if gc, ok := isGateConstantNode(f); ok {
			if !hasTargetScope || assetHit || hostMatchesText(targetHosts, gc.Host+" "+gc.Path+" "+string(f.Payload)) {
				gateConsts = append(gateConsts, entry)
				continue
			}
			omitted++
			continue
		}
		if hasTargetScope {
			if assetHit || hostMatchesText(targetHosts, string(f.Payload)) {
				if isStateBearingFact(f) {
					stateFacts = append(stateFacts, entry)
				} else {
					matched = append(matched, entry)
				}
			} else {
				omitted++
			}
		} else if isStateBearingFact(f) {
			stateFacts = append(stateFacts, entry)
		} else {
			fallback = append(fallback, entry)
		}
	}

	seenFactIDs := map[int64]struct{}{}
	appendBounded := func(src []factEntry, maxAdd, totalCap int) (overflow []factEntry, dropped int) {
		added := 0
		for i, item := range src {
			if _, dup := seenFactIDs[item.id]; dup {
				continue
			}
			if len(targetFacts) < totalCap && (maxAdd < 0 || added < maxAdd) {
				seenFactIDs[item.id] = struct{}{}
				targetFacts = append(targetFacts, item.compact)
				added++
			} else if maxAdd >= 0 && added >= maxAdd {
				overflow = src[i:]
				break
			} else {
				dropped++
			}
		}
		return overflow, dropped
	}

	var extraDrop int
	_, extraDrop = appendBounded(lineage, -1, workerProjectionMaxFacts)
	omitted += extraDrop
	if hasTargetScope {
		var stateOverflow []factEntry
		stateOverflow, extraDrop = appendBounded(stateFacts, workerProjectionMaxStateFacts, workerProjectionMaxFacts)
		omitted += extraDrop
		_, extraDrop = appendBounded(gateConsts, -1, workerProjectionMaxFacts)
		omitted += extraDrop
		_, extraDrop = appendBounded(matched, -1, workerProjectionMaxFacts)
		omitted += extraDrop
		_, extraDrop = appendBounded(stateOverflow, -1, workerProjectionMaxFacts)
		omitted += extraDrop
	} else {
		_, extraDrop = appendBounded(gateConsts, -1, workerProjectionMaxFacts)
		omitted += extraDrop
		fallbackLimit := len(targetFacts) + workerProjectionFallbackFacts
		if fallbackLimit > workerProjectionMaxFacts {
			fallbackLimit = workerProjectionMaxFacts
		}
		stateCap := workerProjectionFallbackFacts / 2
		if stateCap < 1 {
			stateCap = 1
		}
		var stateOverflow []factEntry
		stateOverflow, extraDrop = appendBounded(stateFacts, stateCap, fallbackLimit)
		omitted += extraDrop
		_, extraDrop = appendBounded(fallback, -1, fallbackLimit)
		omitted += extraDrop
		_, extraDrop = appendBounded(stateOverflow, -1, fallbackLimit)
		omitted += extraDrop
	}
	return targetFacts, heldCapabilities, omitted
}

func compactHeldCapability(n *db.Node, cap capabilityPayload) map[string]any {
	m := map[string]any{
		"id":         n.ID,
		"holder":     cap.Holder,
		"verb":       cap.Verb,
		"object":     cap.Object,
		"verified":   cap.Verified,
		"confidence": cap.Confidence,
	}
	if cap.Precondition != "" {
		m["precondition"] = cap.Precondition
	}
	if cap.Evidence != "" {
		m["evidence"] = cap.Evidence
	}
	return m
}

func (t *ToolSet) buildWorkerIntentProjection(ctx context.Context, intent *db.Node) WorkerIntentProjection {
	proj := WorkerIntentProjection{
		TargetFacts:    []map[string]any{},
		TargetFindings: []map[string]any{},
	}
	targetAssetSet := map[int64]struct{}{}
	if intent != nil {
		proj.IntentID = intent.ID
		proj.TargetHosts = t.extractIntentHostsFromNode(intent)
		for _, id := range intentAssetIDs(intent) {
			if id > 0 {
				targetAssetSet[id] = struct{}{}
			}
		}
	}
	if t.ts == nil {
		return proj
	}

	// Collect explicitly linked parent/reference node IDs and asset-anchored
	// fact/finding IDs for this intent so upstream lineage and asset-anchored
	// observations are retained even when hostnames are not repeated in prose.
	refSet := map[int64]bool{}
	if intent != nil && intent.ID > 0 {
		if ids, _, _, err := t.ts.IntentReferenceIDs(ctx, intent.ID, 0, 32); err == nil {
			for _, id := range ids {
				refSet[id] = true
			}
		}
	}
	anchoredNodes := map[int64]bool{}
	if len(targetAssetSet) > 0 {
		ids := make([]int64, 0, len(targetAssetSet))
		for id := range targetAssetSet {
			ids = append(ids, id)
		}
		if m, err := t.ts.NodeIDsAnchoredToAssets(ids); err == nil {
			anchoredNodes = m
		}
	}

	hasTargetScope := len(proj.TargetHosts) > 0 || len(targetAssetSet) > 0

	// 1. Facts: prioritize lineage refs, verified state-bearing facts (reserved
	// slots so high-volume recon cannot evict established chain state),
	// target-host/asset gate_constant facts, and recent target-host/asset facts.
	// Retain held capability nodes across hosts in HeldCapabilities so cross-host
	// state remains visible without pulling in unrelated host facts. When no
	// target hosts or assets can be extracted, fall back to a small bounded
	// window of the latest facts.
	if facts, err := t.ts.ListByKind(db.KindFact, 200); err == nil {
		proj.TargetFacts, proj.HeldCapabilities, proj.OmittedFacts = selectWorkerProjectionFacts(
			facts, proj.TargetHosts, targetAssetSet, refSet, anchoredNodes,
		)
	}

	// 2. Findings: retain findings matching target hosts or asset anchors
	// (or latest 8 if hostless/assetless) so workers avoid filing duplicates.
	if findings, err := t.ts.ListByKind(db.KindFinding, 100); err == nil {
		omitted := 0
		for _, fd := range findings {
			matched := !hasTargetScope || refSet[fd.ID] || anchoredNodes[fd.ID] || assetIDsOverlap(fd.Anchors, targetAssetSet) || hostMatchesText(proj.TargetHosts, string(fd.Payload))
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

	// 3. Open coverage frontier cells matching this intent's assets or target
	// hosts (when the task runs in coverage mode), so the worker knows the exact
	// surface, risk_area, and actor keys to record via record_coverage.
	// Load up to the task's hard frontier cap so large tasks never drop an
	// intent's own asset cells, and prioritize exact asset_id matches before
	// broader host matches.
	if !t.coverageDisabled {
		if rep, err := t.loadCoverageFrontier(db.MaxFrontierCellsPerTask); err == nil && rep != nil && rep.TaskMode == db.TaskModeCoverage {
			var assetCells, hostCells []db.FrontierCell
			for _, cell := range rep.TopUncovered {
				_, assetMatch := targetAssetSet[cell.AssetID]
				if cell.AssetID > 0 && assetMatch {
					assetCells = append(assetCells, cell)
					continue
				}
				if !hasTargetScope || hostMatchesText(proj.TargetHosts, cell.Surface) {
					hostCells = append(hostCells, cell)
				}
			}
			totalMatched := len(assetCells) + len(hostCells)
			for _, cell := range assetCells {
				if len(proj.FrontierCells) >= workerProjectionMaxFrontier {
					break
				}
				proj.FrontierCells = append(proj.FrontierCells, cell)
			}
			for _, cell := range hostCells {
				if len(proj.FrontierCells) >= workerProjectionMaxFrontier {
					break
				}
				proj.FrontierCells = append(proj.FrontierCells, cell)
			}
			if totalMatched > len(proj.FrontierCells) {
				proj.OmittedFrontierCells = totalMatched - len(proj.FrontierCells)
			}
		}
	}

	// 4. Host- and asset-scoped debriefs from prior completed intents in this
	// task, so subsequent workers do not re-test already-falsified hypotheses
	// or miss prior observed state deltas.
	if hasTargetScope {
		proj.PriorFalsifiedClaims, proj.PriorObservedDeltas = t.collectPriorHostDebriefs(proj.IntentID, proj.TargetHosts, targetAssetSet, anchoredNodes)
	}

	// 5. The task and its goal, the goal nodes, the hints and the task
	// credentials, as the full overview gives them. Credentials are not filtered
	// by host: an account declared for a parent domain serves its subdomains.
	proj.TaskFields = t.overviewTaskFields(ctx)

	return proj
}

// renderWorkerIntentProjection formats the intent-scoped subgraph projection
// for the worker's launch user message. The operator's own text keeps its place
// outside env's data envelope; all agent/target-derived content is framed inside
// it (#124).
func renderWorkerIntentProjection(proj WorkerIntentProjection, env dataEnvelope) string {
	b, err := json.Marshal(proj)
	if err != nil {
		return ""
	}
	omissionNote := ""
	if proj.OmittedFacts > 0 || proj.OmittedFindings > 0 {
		// Workers intentionally do not have graph_overview or list_facts: keep
		// this note from naming tools outside WorkerTools(). OmittedFacts counts
		// both unrelated-host filtering and per-view cap truncation, so keep the
		// wording neutral.
		omissionNote = fmt.Sprintf(" (%d fact(s) and %d finding(s) omitted from this intent-scoped view)", proj.OmittedFacts, proj.OmittedFindings)
	}
	return env.intro() +
		renderOverviewSections(proj.TaskFields, env) +
		"\n\n[Intent-scoped context projection for AWARENESS ONLY - execute ONLY your assigned intent" + omissionNote + "]:\n" +
		env.wrap("intent_projection", string(b))
}
