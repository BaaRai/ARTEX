package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

// TaskBrief is a compact coordination snapshot giving a worker immediate visibility
// into active goals, live intents and their worker holders, host mutation leases,
// open hypotheses/capabilities, and the latest 5 facts/findings — eliminating turns
// spent reading peer worker traces just to coordinate.
type TaskBrief struct {
	ActiveGoals           []map[string]any        `json:"active_goals"`
	OpenAndRunningIntents []map[string]any        `json:"open_and_running_intents"`
	LeaseStatus           []intercept.LeaseStatus `json:"lease_status"`
	OpenHypotheses        []map[string]any        `json:"open_hypotheses"`
	CapabilitiesHeld      []map[string]any        `json:"capabilities_held"`
	CapabilitiesRequired  []map[string]any        `json:"capabilities_required"`
	LedgerTotals          map[string]int          `json:"ledger_totals"` // size of the lists above shown only in part
	LastFacts             []map[string]any        `json:"last_facts"`
	LastFindings          []map[string]any        `json:"last_findings"`
	// ReconCovered lists the path prefixes this task already swept.
	ReconCovered []traffic.ReconCoverage `json:"recon_covered,omitempty"`
	// ProjectInvariants are the rules of the project as a whole (projectInvariants).
	ProjectInvariants []projectInvariant `json:"project_invariants,omitempty"`
	// Pivots are the registered tunnels into networks without a direct route.
	Pivots []pivot `json:"pivots,omitempty"`
}

const taskBriefRecentCap = 5

func (t *ToolSet) taskBriefData(ctx context.Context) TaskBrief {
	brief := TaskBrief{
		ActiveGoals:           []map[string]any{},
		OpenAndRunningIntents: []map[string]any{},
		LeaseStatus:           []intercept.LeaseStatus{},
		OpenHypotheses:        []map[string]any{},
		CapabilitiesHeld:      []map[string]any{},
		CapabilitiesRequired:  []map[string]any{},
		LedgerTotals:          map[string]int{},
		LastFacts:             []map[string]any{},
		LastFindings:          []map[string]any{},
		ReconCovered:          t.reconCovered(ctx),
	}

	sg := t.statefulGuard
	if sg == nil {
		sg = intercept.StatefulGuardFromContext(ctx)
	}
	taskIDStr := ""
	if t.taskID > 0 {
		taskIDStr = strconv.FormatInt(t.taskID, 10)
	}
	if actor, ok := intercept.StatefulActorFromContext(ctx); ok && actor.TaskID != "" {
		taskIDStr = actor.TaskID
	}
	if intercept.StatefulGuardEnabled() && sg != nil && taskIDStr != "" {
		brief.LeaseStatus = sg.LeaseStatuses(taskIDStr, "")
	}

	if t.ts == nil {
		return brief
	}

	if goals, err := t.ts.ListByKind(db.KindGoal, 50); err == nil {
		for _, g := range goals {
			if g.State == "met" {
				continue
			}
			var p map[string]any
			_ = json.Unmarshal(g.Payload, &p)
			txt, _ := p["text"].(string)
			txt = strings.TrimSpace(txt)
			if txt == "" {
				continue
			}
			brief.ActiveGoals = append(brief.ActiveGoals, map[string]any{
				"id":      g.ID,
				"state":   g.State,
				"summary": truncOutput(txt, 160),
			})
		}
	}

	if intents, err := t.ts.ListByKind(db.KindIntent, 100); err == nil {
		for _, in := range intents {
			if in.State != "open" && in.State != "running" && in.State != "paused" {
				continue
			}
			var p map[string]any
			_ = json.Unmarshal(in.Payload, &p)
			summ, _ := p["summary"].(string)
			entry := map[string]any{
				"id":      in.ID,
				"state":   in.State,
				"summary": truncOutput(strings.TrimSpace(summ), 160),
			}
			if in.Owner != "" {
				entry["holder"] = in.Owner
			}
			brief.OpenAndRunningIntents = append(brief.OpenAndRunningIntents, entry)
		}
	}

	put := func(key string, dst *[]map[string]any, list []map[string]any) {
		if len(list) == 0 {
			return
		}
		shown, total := newestLedger(list)
		*dst = shown
		if total > 0 {
			brief.LedgerTotals[key] = total
		}
	}
	openHyp, _ := t.hypothesisOverview()
	put("open_hypotheses", &brief.OpenHypotheses, openHyp)
	heldCap, reqCap, _ := t.capabilityOverview()
	put("capabilities_held", &brief.CapabilitiesHeld, heldCap)
	put("capabilities_required", &brief.CapabilitiesRequired, reqCap)

	brief.ProjectInvariants = t.projectInvariants()
	brief.Pivots, _ = t.pivots(ctx)
	if facts, err := t.ts.ListByKind(db.KindFact, 100); err == nil {
		for _, f := range withoutProjectInvariants(facts, brief.ProjectInvariants, nil) {
			if len(brief.LastFacts) >= taskBriefRecentCap {
				break
			}
			if _, ok := isHypothesisNode(f); ok {
				continue
			}
			if _, ok := isCapabilityNode(f); ok || isPivotNode(f) {
				continue
			}
			cf := compactFact(f)
			summ, _ := cf["summary"].(string)
			entry := map[string]any{
				"id":      f.ID,
				"summary": truncOutput(strings.TrimSpace(summ), 160),
			}
			if outcome, ok := cf["outcome"]; ok {
				entry["outcome"] = outcome
			}
			if scope, ok := cf["observation_scope"]; ok {
				entry["observation_scope"] = scope
			}
			if warn, ok := cf["scope_warning"]; ok {
				entry["scope_warning"] = warn
			}
			brief.LastFacts = append(brief.LastFacts, entry)
		}
	}

	if findings, err := t.ts.ListByKind(db.KindFinding, 25); err == nil {
		for _, fd := range findings {
			if len(brief.LastFindings) >= taskBriefRecentCap {
				break
			}
			var fp map[string]any
			_ = json.Unmarshal(fd.Payload, &fp)
			summ, _ := fp["summary"].(string)
			brief.LastFindings = append(brief.LastFindings, map[string]any{
				"id":      fd.ID,
				"summary": truncOutput(strings.TrimSpace(summ), 160),
			})
		}
	}

	return brief
}

func renderWorkerTaskBrief(brief TaskBrief, env dataEnvelope) string {
	// Keep operator goals and guard lease statuses structured; wrap agent/target
	// summaries inside env so derived content never leaves the data envelope.
	plainLeases, framedLeases, leaseOK := splitMutationLeaseSummaries(brief.LeaseStatus)
	if !leaseOK || plainLeases == nil {
		plainLeases = []map[string]any{}
	}
	headerData := map[string]any{
		"active_goals": brief.ActiveGoals,
		"lease_status": plainLeases,
	}
	derivedData := map[string]any{
		"open_and_running_intents": brief.OpenAndRunningIntents,
		"open_hypotheses":          brief.OpenHypotheses,
		"capabilities_held":        brief.CapabilitiesHeld,
		"capabilities_required":    brief.CapabilitiesRequired,
		"ledger_totals":            brief.LedgerTotals,
		"last_facts":               brief.LastFacts,
		"last_findings":            brief.LastFindings,
	}
	if len(framedLeases) > 0 {
		derivedData["lease_holder_summaries"] = framedLeases
	}
	hb, err1 := json.Marshal(headerData)
	if len(brief.ReconCovered) > 0 {
		derivedData["recon_covered"] = brief.ReconCovered
	}
	note := ""
	if len(brief.Pivots) > 0 {
		derivedData["pivots"], note = brief.Pivots, pivotsNote
	}
	if len(brief.ProjectInvariants) > 0 {
		derivedData["project_invariants"] = brief.ProjectInvariants
		note += projectInvariantsNote
	}
	dbBytes, err2 := json.Marshal(derivedData)
	if err1 != nil || err2 != nil {
		return ""
	}
	return "\n\n[task_brief (live coordination summary — avoid reading peer traces unless debugging)]:\n" +
		string(hb) + "\n" + note +
		env.wrap("task_brief", string(dbBytes))
}

func (t *ToolSet) taskBriefTool() actool.CoreTool {
	return readTool("task_brief",
		"Read a compact task coordination summary: active goals, open/running intents and holders, live host lease_status, open hypotheses and capabilities, and the latest 5 facts and findings with ids and one-line summaries. Use this instead of reading peer worker traces to coordinate.",
		obj(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			return jsonResult(t.taskBriefData(ctx))
		})
}

const mutatingVerb = `\b(?:post|put|patch|delete|mutate|upload|deploy|create|update|modify|submit|register|renew|retire|rotate|revoke|write|overwrite|tamper|exploit|trigger)\b`

const mutationFillers = `(?:(?:an?|any|the|further|more|other|another|new|to|try|attempt|send|sending|issue|issuing|make|making|run|running|use|using|repeat|repeating|perform|performing|touch|touching)\s+)*`

var (
	mutatingIntentSummaryRe = regexp.MustCompile(`(?i)` + mutatingVerb)
	// Slash-separated HTTP method lists like "PUT/POST/DELETE" are one object.
	mutatingMethodSlashListRe = regexp.MustCompile(`(?i)\b(?:post|put|patch|delete)(?:\s*/\s*(?:post|put|patch|delete))+\b`)
	// "POST, PUT or DELETE" is one object: its commas end no clause.
	mutatingVerbListRe = regexp.MustCompile(`(?i)` + mutatingVerb + `(?:\s*,\s*` + mutatingVerb + `)*\s*,?\s+(?:or|nor)\s+` + mutatingVerb +
		`|\b(?-i:POST|PUT|PATCH|DELETE)(?:\s*,\s*(?-i:POST|PUT|PATCH|DELETE))*\s*,?\s+and\s+(?-i:POST|PUT|PATCH|DELETE)\b`)
	// Preserve "so far" as one token so intentClauseEndRe does not split on "so".
	soFarPhraseRe     = regexp.MustCompile(`(?i)\bso\s+far\b`)
	intentClauseEndRe = regexp.MustCompile(`(?i)[;!?\n()]|[.,:](?:\s|$)|\s[-\x{2013}\x{2014}]+\s|\b(?:and|but|then|however|also|so|please)\b`)
	// A prohibition is a negated verb, an HTTP method that a clause goes
	// without, or a clause-leading "no <HTTP method>" phrase with no trailing
	// predicate (so declarative observations like "No POST requests to /import
	// have been tried" stay mutating). Any other negation can describe the
	// target or how to mutate it ("without a token POST /cart").
	prohibitionRe = regexp.MustCompile(`(?i)(?:\b(?:(?:do not|don['\x{2019}]?t|never)\s+` + mutationFillers + mutatingVerb + `(.*)` +
		`|(?:without|no further|avoid|skip|instead of)\s+` + mutationFillers + `(?:post|put|patch|delete)((?:\s+(?:to|on|at|against|requests?|probes?|calls?|attempts?)\b|\s*/).*|\s+(?:methods?|writes?|endpoints?)(?:\s+(?:to|on|at|against|for|in|from|or|nor)\b.*|\s*/.*|\s*)|\s*))` +
		`|^\s*no\s+` + mutationFillers + `(?:post|put|patch|delete)((?:\s+(?:requests?|probes?|calls?|attempts?|methods?))?(?:\s+(?:(?:to|on|at|against)\s+)?(?:/\S*|\S+://\S+))?\s*))$`)
	// A negation before the prohibition turns it around ("don't skip POST /cart").
	negationRe = regexp.MustCompile(`(?i)\b(?:not|no|never|cannot|impossible|incomplete|unable|don['\x{2019}]?t|\w+n['\x{2019}]t)\b`)
	// These turn a prohibition into a condition.
	conditionalRe = regexp.MustCompile(`(?i)\b(?:unless|until|except|before|when|if|without|only|yet|once|twice|more than|other than|besides|apart from|with|as|using|via)\b`)
	// A preceding, parenthesized, or newline-separated clause starting with a
	// conditional conjunction still attaches a condition to the prohibition.
	attachedConditionalRe = regexp.MustCompile(`(?i)^\s*(?:unless|until|except|before|when|if|only\s+(?:if|when|after)|provided(?:\s+that)?|as\s+long\s+as|once|after)\b`)
	afterExplanatoryRe    = regexp.MustCompile(`(?i)^\s*after\s+all\s*$`)
	onceExplanatoryRe     = regexp.MustCompile(`(?i)^\s*once\s+(?:was|is|were|has|had)\b`)
	providedByRe          = regexp.MustCompile(`(?i)^\s*provided\s+by\b`)
	sentenceBoundaryRe    = regexp.MustCompile(`[.!?]`)
	abbrevEndRe           = regexp.MustCompile(`(?i)(?:^|[\s\p{Z}])(?:[a-z]\.[a-z]|etc|vs|dr|mr|ms)$`)
	// An order to change something in words that mutatingVerb leaves out. It counts
	// next to a prohibition ("do not modify users, add one").
	changeOrderRe = regexp.MustCompile(`(?i)^\s*(?:(?:then|first|instead|just|only)\s+)?(?:add|insert|remove|edit|change|set|reset|replace|send|enable|disable|drop)\b`)
	// A path, or one more verb after "or", asks for nothing by itself.
	prohibitedRestRe = regexp.MustCompile(`(?i)(?:^|\s)/\S*|\S+://\S+|\b(?:or|nor)\s+(?:\w+\s+)?` + mutatingVerb)
)

func isAttachedConditional(clause string) bool {
	return attachedConditionalRe.MatchString(clause) &&
		!afterExplanatoryRe.MatchString(clause) &&
		!onceExplanatoryRe.MatchString(clause) &&
		!providedByRe.MatchString(clause)
}

func isSentenceBoundary(before, sep string) bool {
	trimmedSep := strings.TrimSpace(sep)
	if trimmedSep == ")" {
		trimmedBefore := strings.TrimSpace(before)
		if base, ok := strings.CutSuffix(trimmedBefore, "."); ok {
			return !abbrevEndRe.MatchString(base)
		}
		return false
	}
	return sentenceBoundaryRe.MatchString(sep) && (trimmedSep != "." || !abbrevEndRe.MatchString(before))
}

func splitClausesWithSeps(s string, re *regexp.Regexp) (clauses, seps []string) {
	idx := re.FindAllStringIndex(s, -1)
	clauses = make([]string, 0, len(idx)+1)
	seps = make([]string, 0, len(idx))
	pos := 0
	for _, span := range idx {
		clauses = append(clauses, s[pos:span[0]])
		seps = append(seps, s[span[0]:span[1]])
		pos = span[1]
	}
	clauses = append(clauses, s[pos:])
	return clauses, seps
}

// intentLooksMutating reports whether a clause of the summary asks for a
// mutation. A clause that only forbids one does not.
func intentLooksMutating(summary string) bool {
	summary = soFarPhraseRe.ReplaceAllString(summary, "so_far")
	summary = mutatingMethodSlashListRe.ReplaceAllString(summary, "POST")
	summary = mutatingVerbListRe.ReplaceAllString(summary, "POST")
	clauses, seps := splitClausesWithSeps(summary, intentClauseEndRe)
	for i, clause := range clauses {
		if m := prohibitionRe.FindStringSubmatch(clause); m != nil {
			rest := m[1] + m[2] + m[3]
			if !conditionalRe.MatchString(rest) {
				attachedCond := false
				for j := i - 1; j >= 0; j-- {
					if isSentenceBoundary(clauses[j], seps[j]) {
						break
					}
					if strings.TrimSpace(clauses[j]) == "" {
						continue
					}
					attachedCond = isAttachedConditional(clauses[j])
					break
				}
				if !attachedCond {
					for j := i + 1; j < len(clauses); j++ {
						if isSentenceBoundary(clauses[j-1], seps[j-1]) {
							break
						}
						if strings.TrimSpace(clauses[j]) == "" {
							continue
						}
						attachedCond = isAttachedConditional(clauses[j])
						break
					}
				}
				if !attachedCond {
					if before := strings.TrimSuffix(clause, m[0]); !negationRe.MatchString(before) {
						clause = before + prohibitedRestRe.ReplaceAllString(rest, " ")
					}
				}
			}
		}
		if mutatingIntentSummaryRe.MatchString(clause) || changeOrderRe.MatchString(clause) && mutatingIntentSummaryRe.MatchString(summary) {
			return true
		}
	}
	return false
}

func (t *ToolSet) extractIntentTargetHosts(it intentItem) []string {
	seen := map[string]bool{}
	var hosts []string
	add := func(h string) {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		hosts = append(hosts, h)
	}
	for _, raw := range probeURLRe.FindAllString(it.Summary, 8) {
		if u, err := url.Parse(strings.TrimRight(raw, `.,;:'")`)); err == nil && u.Hostname() != "" {
			add(u.Hostname())
		}
	}
	if t.as != nil {
		if ids := pidList(it.AssetIDs); len(ids) > 0 {
			if assets, err := t.as.GetByIDs(ids); err == nil {
				for _, a := range assets {
					if a == nil {
						continue
					}
					if a.Domain != "" {
						add(a.Domain)
					}
					if a.URL != "" {
						if u, perr := url.Parse(a.URL); perr == nil && u.Hostname() != "" {
							add(u.Hostname())
						}
					}
					if a.IP != "" {
						add(a.IP)
					}
				}
			}
		}
	}
	return hosts
}

// checkActiveLeaseForNewIntent prevents the planner from queuing a competing
// mutating intent against a host with an active (non-stale) mutation lease,
// unless the intent is read-only or explicitly sets wait_for_lease=true.
func (t *ToolSet) checkActiveLeaseForNewIntent(it intentItem) error {
	if !intercept.StatefulGuardEnabled() || t.statefulGuard == nil || t.taskID <= 0 {
		return nil
	}
	if !intentLooksMutating(it.Summary) {
		return nil
	}
	if it.WaitForLease {
		return nil
	}
	taskIDStr := strconv.FormatInt(t.taskID, 10)
	hosts := t.extractIntentTargetHosts(it)
	for _, h := range hosts {
		for _, ls := range t.statefulGuard.LeaseStatuses(taskIDStr, h) {
			if ls.Stale {
				continue
			}
			summaryNote := ""
			if summary := quoteHookRefusals(intercept.SanitizeLeaseSummary(ls.HolderIntentSummary)); summary != "" {
				summaryNote = fmt.Sprintf(" (%q)", summary)
			}
			return fmt.Errorf(
				"host %s has an active mutation lease held by intent #%d%s (held %ds, last heartbeat %ds ago): pick a read-only direction, wait for intent #%d to finish, or set wait_for_lease: true on add_intent",
				ls.Host, ls.HolderIntentID, summaryNote, ls.AgeSeconds, ls.LastHeartbeatAgeSeconds, ls.HolderIntentID,
			)
		}
	}
	return nil
}
