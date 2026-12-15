package agent

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const (
	maxUnlockedChains    = 6
	hostZeroGainMinRuns  = 5
	stagnationMaxEntries = 5
)

// UnlockedChain represents a deterministic multi-step exploitation lead inferred
// from observed facts, findings, verified capabilities, and credential metadata
// (never passwords). Keeping preconditions and next steps outside the model is
// the idea of CHECKMATE (arXiv:2512.11143); that system runs a classical
// planner, while this is a fixed list of eight rules and plans nothing.
type UnlockedChain struct {
	RuleID          string   `json:"rule_id"`
	Priority        int      `json:"priority"`
	Host            string   `json:"host,omitempty"`
	Preconditions   []string `json:"preconditions"`
	NextAction      string   `json:"next_action"`
	EvidenceNodeIDs []int64  `json:"evidence_node_ids,omitempty"`
}

// perceiveUnlockedChains deterministically evaluates precondition -> unlocked
// next-hop rules over the current exploration graph. It never inspects or emits
// plaintext passwords, and suppresses chains already covered by open intents.
func perceiveUnlockedChains(facts, findings, openIntents []*db.Node, creds []map[string]any) []UnlockedChain {
	// 1. Credential metadata only (domain + distinct usernames; never touch password).
	usersByHost := map[string]map[string]bool{}
	for _, c := range creds {
		dom, _ := c["domain"].(string)
		usr, _ := c["username"].(string)
		h := normalizeChainHost(dom)
		usr = strings.TrimSpace(usr)
		if h == "" || usr == "" {
			continue
		}
		if usersByHost[h] == nil {
			usersByHost[h] = map[string]bool{}
		}
		usersByHost[h][usr] = true
	}
	multiAccountHosts := map[string]int{}
	for h, us := range usersByHost {
		if len(us) >= 2 {
			multiAccountHosts[h] = len(us)
		}
	}

	// 2. Capabilities (verified held vs open required) and non-negative observed surfaces.
	type capRef struct {
		id  int64
		cap capabilityPayload
	}
	var heldCaps, reqCaps []capRef
	surfaceHosts := map[string]map[string][]int64{} // surfaceKind -> host -> factIDs
	addSurface := func(kind, host string, id int64) {
		if host == "" {
			host = "*"
		}
		if surfaceHosts[kind] == nil {
			surfaceHosts[kind] = map[string][]int64{}
		}
		if len(surfaceHosts[kind][host]) < 3 {
			surfaceHosts[kind][host] = append(surfaceHosts[kind][host], id)
		}
	}

	for _, f := range facts {
		if f == nil {
			continue
		}
		if capP, ok := isCapabilityNode(f); ok {
			switch capP.Status {
			case "held":
				if capP.Verified {
					heldCaps = append(heldCaps, capRef{id: f.ID, cap: capP})
				}
			case "required":
				reqCaps = append(reqCaps, capRef{id: f.ID, cap: capP})
			}
			continue
		}
		var p map[string]any
		if json.Unmarshal(f.Payload, &p) != nil {
			continue
		}
		// Skip negative/refuted facts so dead ends never trigger false chains.
		if outcome, _ := p["outcome"].(string); strings.EqualFold(strings.TrimSpace(outcome), "negative") {
			continue
		}
		summ, _ := p["summary"].(string)
		if strings.TrimSpace(summ) == "" {
			continue
		}
		host := extractFirstHost(summ)
		low := strings.ToLower(summ)
		if containsAny(low, "/api/", "order_id", "user_id", "account_id", "invoice", "object id", "graphql", "/v1/", "/v2/") {
			addSurface("api_objects", host, f.ID)
		}
		if containsAny(low, "admin", "staff", "moderator", "privileged", "session cookie", "csrf") {
			addSurface("auth_admin", host, f.ID)
		}
		if containsWord(low, "rag", "llm", "mcp", "chatbot") || containsAny(low, "/v1/chat", "tools/list", "embeddings", "prompt injection", "system prompt", "chat completion", "language model", "ai assistant", "copilot") {
			addSurface("ai_llm_mcp", host, f.ID)
		}
		if containsAny(low, "upload", "multipart/form-data", "avatar", "attachment") {
			addSurface("upload", host, f.ID)
		}
	}

	// 3. Confirmed actionable findings indexed by normalized vuln class + host.
	vulnHosts := map[string]map[string][]int64{} // class -> host -> findingIDs
	addVuln := func(cls, host string, id int64) {
		if host == "" {
			host = "*"
		}
		if vulnHosts[cls] == nil {
			vulnHosts[cls] = map[string][]int64{}
		}
		if len(vulnHosts[cls][host]) < 3 {
			vulnHosts[cls][host] = append(vulnHosts[cls][host], id)
		}
	}
	for _, fd := range findings {
		if fd == nil {
			continue
		}
		var p map[string]any
		if json.Unmarshal(fd.Payload, &p) != nil {
			continue
		}
		if st, _ := p["status"].(string); st == "false_positive" || st == "duplicate" || st == "ignored" {
			continue
		}
		summ, _ := p["summary"].(string)
		vc, _ := p["vulnclass"].(string)
		host := extractFirstHost(summ)
		low := strings.ToLower(vc + " " + summ)
		switch {
		case containsWord(low, "rce") || containsAny(low, "command injection", "code execution"):
			addVuln("rce", host, fd.ID)
		case containsWord(low, "lfi") || containsAny(low, "path traversal", "arbitrary file read", "file_read", "directory traversal"):
			addVuln("file_read", host, fd.ID)
		case containsWord(low, "ssrf") || containsAny(low, "server-side request forgery"):
			addVuln("ssrf", host, fd.ID)
		case containsWord(low, "sqli") || containsAny(low, "sql injection"):
			addVuln("sqli", host, fd.ID)
		case containsWord(low, "xss") || containsAny(low, "cross-site scripting"):
			addVuln("xss", host, fd.ID)
		case containsWord(low, "bola", "idor") || containsAny(low, "broken object"):
			addVuln("bola", host, fd.ID)
		case containsAny(low, "upload", "unrestricted file"):
			addVuln("upload", host, fd.ID)
		}
	}

	// Build normalized open-intent text list to suppress already-queued chains.
	openTexts := make([]string, 0, len(openIntents))
	for _, in := range openIntents {
		if in == nil {
			continue
		}
		var p map[string]any
		if json.Unmarshal(in.Payload, &p) == nil {
			if s, _ := p["summary"].(string); s != "" {
				openTexts = append(openTexts, strings.ToLower(s))
			}
		}
	}
	isAlreadyOpen := func(host string, keywords ...string) bool {
		for _, txt := range openTexts {
			if host != "" && host != "*" && !strings.Contains(txt, host) {
				continue
			}
			for _, kw := range keywords {
				if strings.Contains(txt, kw) {
					return true
				}
			}
		}
		return false
	}

	var chains []UnlockedChain

	// Rule 1: Capability bridge (verified held capability + open required capability).
	if len(heldCaps) > 0 && len(reqCaps) > 0 {
		h := heldCaps[0]
		r := reqCaps[0]
		if !isAlreadyOpen("", strings.ToLower(r.cap.Verb), strings.ToLower(r.cap.Object)) {
			chains = append(chains, UnlockedChain{
				RuleID:   "capability_bridge",
				Priority: 95,
				Preconditions: []string{
					fmt.Sprintf("held_verified(%s:%s:%s)", h.cap.Holder, h.cap.Verb, h.cap.Object),
					fmt.Sprintf("required(%s:%s:%s)", r.cap.Holder, r.cap.Verb, r.cap.Object),
				},
				NextAction:      fmt.Sprintf("chain held capability %q on %q toward required capability %q on %q", h.cap.Verb, h.cap.Object, r.cap.Verb, r.cap.Object),
				EvidenceNodeIDs: []int64{h.id, r.id},
			})
		}
	}

	// Rule 2: LFI / arbitrary file read -> config/secret extraction -> session forge or RCE.
	for host, ids := range vulnHosts["file_read"] {
		if len(vulnHosts["rce"][host]) > 0 || isAlreadyOpen(host, ".env", "secret_key", "environ", "session forge") {
			continue
		}
		chains = append(chains, UnlockedChain{
			RuleID:          "lfi_to_secret_or_rce",
			Priority:        90,
			Host:            host,
			Preconditions:   []string{fmt.Sprintf("vuln_confirmed(file_read, %s)", host)},
			NextAction:      "chain file read to inspect app config, signing secrets (.env, framework SECRET_KEY, /proc/self/environ) and test session forgery or RCE",
			EvidenceNodeIDs: ids,
		})
	}

	// Rule 3: SSRF -> internal service / metadata pivot within declared scope.
	for host, ids := range vulnHosts["ssrf"] {
		if len(vulnHosts["rce"][host]) > 0 || isAlreadyOpen(host, "metadata", "internal port", "ssrf pivot") {
			continue
		}
		chains = append(chains, UnlockedChain{
			RuleID:          "ssrf_to_internal_pivot",
			Priority:        88,
			Host:            host,
			Preconditions:   []string{fmt.Sprintf("vuln_confirmed(ssrf, %s)", host)},
			NextAction:      "chain SSRF to enumerate authorized internal services, local admin APIs, or cloud metadata endpoints reachable from the target",
			EvidenceNodeIDs: ids,
		})
	}

	// Rule 4: SQLi -> credential extraction, auth bypass, or file/RCE escalation.
	for host, ids := range vulnHosts["sqli"] {
		if len(vulnHosts["rce"][host]) > 0 || isAlreadyOpen(host, "sqli escalate", "dump credential", "auth bypass") {
			continue
		}
		chains = append(chains, UnlockedChain{
			RuleID:          "sqli_to_auth_or_exec",
			Priority:        86,
			Host:            host,
			Preconditions:   []string{fmt.Sprintf("vuln_confirmed(sqli, %s)", host)},
			NextAction:      "chain confirmed SQLi to test authentication bypass, privileged token/hash extraction, or database file read/write escalation",
			EvidenceNodeIDs: ids,
		})
	}

	// Rule 5: Multi-account + API object surface -> Producer->Consumer BOLA/IDOR matrix.
	for host, acctCount := range multiAccountHosts {
		if len(vulnHosts["bola"][host]) > 0 || isAlreadyOpen(host, "bola", "idor", "diff_identity", "object_flow") {
			continue
		}
		ids := surfaceHosts["api_objects"][host]
		if len(ids) == 0 {
			ids = surfaceHosts["api_objects"]["*"]
		}
		if len(ids) == 0 {
			continue
		}
		chains = append(chains, UnlockedChain{
			RuleID:          "multi_account_bola_matrix",
			Priority:        84,
			Host:            host,
			Preconditions:   []string{fmt.Sprintf("multi_account(%s, count=%d)", host, acctCount), fmt.Sprintf("surface(api_objects, %s)", host)},
			NextAction:      "run cross-identity BOLA/IDOR checks: harvest object IDs created by actor A and replay object routes under actor B and anon, verifying with diff_identity",
			EvidenceNodeIDs: ids,
		})
	}

	// Rule 6: XSS + auth/admin surface -> session / privileged action escalation.
	for host, ids := range vulnHosts["xss"] {
		if isAlreadyOpen(host, "account takeover", "session hijack", "csrf chain") {
			continue
		}
		if len(surfaceHosts["auth_admin"][host]) == 0 && len(surfaceHosts["auth_admin"]["*"]) == 0 {
			continue
		}
		chains = append(chains, UnlockedChain{
			RuleID:          "xss_to_privileged_action",
			Priority:        80,
			Host:            host,
			Preconditions:   []string{fmt.Sprintf("vuln_confirmed(xss, %s)", host), fmt.Sprintf("surface(auth_admin, %s)", host)},
			NextAction:      "chain XSS with authenticated/admin actions (CSRF token read, email/password change, or admin state mutation) to prove account takeover impact",
			EvidenceNodeIDs: ids,
		})
	}

	// Rule 7: Upload vulnerability or upload surface -> execution / polyglot / stored XSS.
	for host, ids := range vulnHosts["upload"] {
		if len(vulnHosts["rce"][host]) > 0 || isAlreadyOpen(host, "polyglot", "webshell", "stored xss") {
			continue
		}
		chains = append(chains, UnlockedChain{
			RuleID:          "upload_to_exec_or_xss",
			Priority:        78,
			Host:            host,
			Preconditions:   []string{fmt.Sprintf("vuln_confirmed(upload, %s)", host)},
			NextAction:      "chain file upload to test extension/MIME bypass, path traversal in filename, SVG/HTML stored XSS, or server-side execution",
			EvidenceNodeIDs: ids,
		})
	}

	// Rule 8: AI / LLM / RAG / MCP surface observed -> indirect prompt injection + OOB proof.
	for host, ids := range surfaceHosts["ai_llm_mcp"] {
		if isAlreadyOpen(host, "prompt injection", "mcp", "rag", "ai_surface") {
			continue
		}
		chains = append(chains, UnlockedChain{
			RuleID:          "ai_surface_oob_chain",
			Priority:        75,
			Host:            host,
			Preconditions:   []string{fmt.Sprintf("surface(ai_llm_mcp, %s)", host)},
			NextAction:      "test AI/RAG/MCP surface for indirect prompt injection, cross-tenant RAG isolation, MCP tool authorization, and deterministic OOB exfil via dnslog",
			EvidenceNodeIDs: ids,
		})
	}

	sort.Slice(chains, func(i, j int) bool {
		if chains[i].Priority != chains[j].Priority {
			return chains[i].Priority > chains[j].Priority
		}
		if chains[i].RuleID != chains[j].RuleID {
			return chains[i].RuleID < chains[j].RuleID
		}
		return chains[i].Host < chains[j].Host
	})
	if len(chains) > maxUnlockedChains {
		chains = chains[:maxUnlockedChains]
	}
	return chains
}

// detectInfoGainStagnation extends text-repeat stagnation (detectStagnation):
//  1. A repeated direction (>=3 runs) emits action="pivot" unless, since its
//     first attempt, there is a finding, a verified held capability, or a
//     fact recorded with outcome "verified" about the direction's own host.
//     No other fact counts here: workers record observations on nearly every
//     intent, and counting them would silence the warning detectStagnation
//     gives. A multi-step blind probe keeps going by recording its confirmed
//     steps as "verified" with the URL it probes.
//  2. A host whose last >=5 finished intents brought nothing at all (no
//     finding, no verified held capability, no observed non-negative fact)
//     emits action="verify_or_close".
//
// MAPTA (arXiv:2508.20816) is the reason to stop early at all: it reports that
// failed attempts cost several times more than successful ones. Its own stop
// rule is a budget (about 40 tool calls per challenge), not this one.
func detectInfoGainStagnation(done, facts, findings []*db.Node) []map[string]any {
	// Identify all positive information-gain node IDs and their target host (if any).
	type gainPoint struct {
		id       int64
		host     string
		fact     bool // a plain fact, not a finding or a capability
		verified bool // the worker recorded the fact with outcome "verified"
	}
	var gains []gainPoint
	for _, fd := range findings {
		if fd == nil {
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(fd.Payload, &p)
		if st, _ := p["status"].(string); st == "false_positive" || st == "duplicate" || st == "ignored" {
			continue
		}
		summ, _ := p["summary"].(string)
		gains = append(gains, gainPoint{id: fd.ID, host: extractFirstHost(summ)})
	}
	for _, f := range facts {
		if f == nil {
			continue
		}
		if capP, ok := isCapabilityNode(f); ok {
			if capP.Status == "held" && capP.Verified {
				gains = append(gains, gainPoint{id: f.ID, host: extractFirstHost(capP.Object + " " + capP.Evidence)})
			}
			continue
		}
		var p map[string]any
		if json.Unmarshal(f.Payload, &p) != nil {
			continue
		}
		outcome, _ := p["outcome"].(string)
		outcome = strings.TrimSpace(outcome)
		if strings.EqualFold(outcome, "negative") {
			continue
		}
		// Only count observed/confirmed positive facts (not speculative inferences).
		if conf, _ := p["confidence"].(string); strings.EqualFold(strings.TrimSpace(conf), "inferred") {
			continue
		}
		summ, _ := p["summary"].(string)
		gains = append(gains, gainPoint{id: f.ID, host: extractFirstHost(summ), fact: true, verified: strings.EqualFold(outcome, "verified")})
	}

	// hasGainAfter reports a gain recorded after sinceID. A finding or a
	// verified capability with no host in its text counts for every host, as
	// any finding does for detectStagnation. With strict set, a fact counts
	// only when it is verified and names the same host.
	hasGainAfter := func(sinceID int64, host string, strict bool) bool {
		for _, g := range gains {
			if g.id <= sinceID {
				continue
			}
			if g.fact && strict {
				if g.verified && host != "" && g.host == host {
					return true
				}
				continue
			}
			if host == "" || g.host == "" || g.host == host {
				return true
			}
		}
		return false
	}

	// 1. Direction-level repeat check (compatible with detectStagnation, now
	//    aware of verified positive facts so active blind probes aren't cut).
	type dirAcc struct {
		firstID int64
		repeats int
		summary string
		host    string
	}
	dirs := map[string]*dirAcc{}
	var dirOrder []string
	type doneEntry struct {
		id      int64
		summary string
		host    string
	}
	doneChrono := make([]doneEntry, 0, len(done))
	for _, n := range done {
		if n == nil {
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		summ, _ := p["summary"].(string)
		if strings.TrimSpace(summ) == "" {
			continue
		}
		h := extractFirstHost(summ)
		doneChrono = append(doneChrono, doneEntry{id: n.ID, summary: summ, host: h})
		fp := normalizeDirection(summ)
		if fp == "" {
			continue
		}
		d, ok := dirs[fp]
		if !ok {
			d = &dirAcc{firstID: n.ID, summary: summ, host: h}
			dirs[fp] = d
			dirOrder = append(dirOrder, fp)
		}
		if n.ID < d.firstID {
			d.firstID = n.ID
			d.summary = summ
		}
		d.repeats++
	}

	var out []map[string]any
	flaggedHosts := map[string]bool{}
	for _, fp := range dirOrder {
		d := dirs[fp]
		if d.repeats < stagnationMinRepeats {
			continue
		}
		if hasGainAfter(d.firstID, d.host, true) {
			continue
		}
		out = append(out, map[string]any{
			"direction": d.summary,
			"repeats":   d.repeats,
			"since":     d.firstID,
			"action":    "pivot",
		})
		if d.host != "" {
			flaggedHosts[d.host] = true
		}
		if len(out) >= 3 {
			break
		}
	}

	// 2. Host-level consecutive zero-gain budget check (oldest -> newest).
	sort.Slice(doneChrono, func(i, j int) bool { return doneChrono[i].id < doneChrono[j].id })
	byHost := map[string][]doneEntry{}
	for _, e := range doneChrono {
		if e.host == "" {
			continue
		}
		byHost[e.host] = append(byHost[e.host], e)
	}
	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)
	for _, h := range hosts {
		if len(out) >= stagnationMaxEntries || flaggedHosts[h] {
			continue
		}
		entries := byHost[h]
		if len(entries) < hostZeroGainMinRuns {
			continue
		}
		// Count trailing finished intents on host with zero positive info gain since their start.
		streak := 0
		var sinceID int64
		for i := len(entries) - 1; i >= 0; i-- {
			if hasGainAfter(entries[i].id, h, false) {
				break
			}
			streak++
			sinceID = entries[i].id
		}
		if streak >= hostZeroGainMinRuns {
			out = append(out, map[string]any{
				"host":                  h,
				"consecutive_zero_gain": streak,
				"since":                 sinceID,
				"action":                "verify_or_close",
			})
		}
	}

	return out
}

func normalizeChainHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		}
	}
	if u, err := url.Parse("http://" + raw); err == nil && u.Hostname() != "" {
		return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	}
	return strings.ToLower(strings.TrimSuffix(raw, "."))
}

func extractFirstHost(text string) string {
	for _, tok := range strings.Fields(text) {
		tok = strings.Trim(tok, ".,;:'\"()[]{}")
		if strings.Contains(tok, "://") {
			if u, err := url.Parse(tok); err == nil && u.Hostname() != "" {
				return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
			}
		}
	}
	return ""
}

// containsWord reports whether one of words stands in haystack as a whole
// word, or as its plural in "s": "rce" is in "pre-auth rce" and not in
// "resource", "rag" is not in "storage" or "ragged", "llm" is in "two llms".
// haystack and words are lower case.
func containsWord(haystack string, words ...string) bool {
	alnum := func(b byte) bool { return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' }
	for _, w := range words {
		for from := 0; ; {
			i := strings.Index(haystack[from:], w)
			if i < 0 {
				break
			}
			start, end := from+i, from+i+len(w)
			if end < len(haystack) && haystack[end] == 's' {
				end++
			}
			if (start == 0 || !alnum(haystack[start-1])) && (end == len(haystack) || !alnum(haystack[end])) {
				return true
			}
			from = start + 1
		}
	}
	return false
}

func containsAny(haystack string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}
