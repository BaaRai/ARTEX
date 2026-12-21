package agent

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// in-flight intent states: work that is queued, executing, or resumable.
// Finished intents (done/exhausted/blocked/deleted/cancelled) are not
// duplicates: re-dispatching a finished direction is governed by the
// planner's recent_done rules instead.
func isInFlightIntentState(state string) bool {
	switch state {
	case "open", "running", "paused":
		return true
	default:
		return false
	}
}

// intentPayloadAssets extracts the asset ids bound to an intent node,
// mirroring compactIntents: asset_ids first, then the legacy target_ids
// and target_id payload keys.
func intentPayloadAssets(n *db.Node) []int64 {
	var p map[string]any
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		return nil
	}
	toIDs := func(v any) []int64 {
		var out []int64
		switch t := v.(type) {
		case []any:
			for _, e := range t {
				if f, ok := e.(float64); ok {
					out = append(out, int64(f))
				}
			}
		case float64:
			out = append(out, int64(t))
		}
		return out
	}
	if v, ok := p["asset_ids"]; ok && v != nil {
		return toIDs(v)
	}
	if v, ok := p["target_ids"]; ok && v != nil {
		return toIDs(v)
	}
	if v, ok := p["target_id"]; ok && v != nil && v != "" {
		return toIDs(v)
	}
	return nil
}

func intentPayloadSummary(n *db.Node) string {
	var p map[string]any
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		return ""
	}
	s, _ := p["summary"].(string)
	return s
}

func sharesAny(a, b []int64) bool {
	set := make(map[int64]struct{}, len(a))
	for _, v := range a {
		set[v] = struct{}{}
	}
	for _, v := range b {
		if _, ok := set[v]; ok {
			return true
		}
	}
	return false
}

// findDuplicateIntent returns the in-flight intent duplicating a new
// direction, or nil. A duplicate is an in-flight intent whose normalized
// summary fingerprint matches the new one (or whose wording is a near
// duplicate: token Dice similarity >= nearDuplicateSimilarity) AND which
// shares the target (overlapping asset ids, or a shared upstream parent
// fact/finding), or where neither side binds any assets at all (identical
// wording with no target signal is the same direction). Fingerprint alone
// never refuses when the two sides bind different assets: normalizeDirection
// collapses digits, so "probe 10.0.0.5" and "probe 10.0.0.6" fingerprint the
// same while aiming at different hosts. Near-duplicate wording additionally
// requires the two sides not to name different hosts. Pure function over the
// candidate list so it is unit-testable without a store.
func findDuplicateIntent(summary string, assets, parents []int64, existing []*db.Node, parentsOf map[int64][]int64) *db.Node {
	fp := normalizeDirection(summary)
	if fp == "" {
		return nil
	}
	tokens := directionTokens(summary)
	newHost := extractIntentHost(nil, summary)
	newMethods := intentExplicitMethods(summary)
	newPaths := intentExplicitPaths(summary)
	newParams := intentExplicitQueryParams(summary)
	newActors := intentExplicitActors(summary)
	for _, n := range existing {
		if !isInFlightIntentState(n.State) {
			continue
		}
		other := intentPayloadSummary(n)
		if other == "" {
			continue
		}
		// Explicit differences in HTTP method or route are different work even
		// when wording and digit-collapsed fingerprints agree ("GET /login" vs
		// "POST /login", "/v1/status" vs "/v2/status"). Routes compare the
		// complete sets: a shared /login does not make {/login,/users} and
		// {/login,/admin} the same work. The stagnation matcher keeps the
		// intersection test, which only asks whether they can be the same work.
		if explicitSetsDiffer(newMethods, intentExplicitMethods(other)) {
			continue
		}
		if explicitSetsDiffer(newPaths, intentExplicitPaths(other)) {
			continue
		}
		if explicitSetsDiffer(intentExplicitMethodRoutes(summary), intentExplicitMethodRoutes(other)) {
			continue
		}
		if explicitSetsDiffer(intentExplicitURLTargets(summary), intentExplicitURLTargets(other)) {
			continue
		}
		// Different query-parameter targets on the same path are different work:
		// "?name=alice" tests a different input than "?email=alice". A shared
		// parameter (page=1) does not make the complete sets the same.
		if explicitSetsDiffer(newParams, intentExplicitQueryParams(other)) {
			continue
		}
		// An authorization check as one actor is different work from the same
		// check as another ("as alice" vs "as bob"): untested identities are
		// an open dimension, so token similarity alone must not merge them.
		if explicitSetsDiffer(newActors, intentExplicitActors(other)) {
			continue
		}
		exact := normalizeDirection(other) == fp
		if !exact {
			if tokenDice(tokens, directionTokens(other)) < nearDuplicateSimilarity {
				continue
			}
			// A near duplicate on a different host (or naming a different set of
			// hosts) is a different target, not a restatement: token overlap
			// alone must not merge them.
			newHosts := intentExplicitHosts(summary)
			otherHosts := intentExplicitHosts(other)
			if len(newHosts) > 0 && len(otherHosts) > 0 && explicitSetsDiffer(newHosts, otherHosts) {
				continue
			}
			if otherHost := extractIntentHost(nil, other); newHost != "" && otherHost != "" && !strings.EqualFold(newHost, otherHost) {
				continue
			}
			// Different explicit services of one host are different work too:
			// compare the complete sets, so a shared endpoint does not merge
			// {app:8443} with {app:8443, api:9443}.
			if explicitSetsDiffer(intentExplicitEndpoints(summary), intentExplicitEndpoints(other)) {
				continue
			}
			// Compare all recognized vulnerability classes: "SSRF and XSS" is
			// different work from "SSRF and SQLi". Only identical sets (or a
			// side with no recognized class) stay eligible for deduplication.
			if a, b := intentVulnClasses(strings.ToLower(summary)), intentVulnClasses(strings.ToLower(other)); len(a) > 0 && len(b) > 0 && explicitSetsDiffer(a, b) {
				continue
			}
		}
		otherAssets := intentPayloadAssets(n)
		if sharesAny(assets, otherAssets) {
			return n
		}
		// Shared lineage alone is not enough when both sides bind their own
		// distinct assets: the task origin is a parent of every top-level
		// intent, so citing it must not refuse work on a different target.
		if sharesAny(parents, parentsOf[n.ID]) && (len(assets) == 0 || len(otherAssets) == 0) {
			return n
		}
		if len(assets) == 0 && len(otherAssets) == 0 {
			return n
		}
	}
	return nil
}

// intentMethodRe matches explicit HTTP verbs named in an intent summary.
var intentMethodRe = regexp.MustCompile(`(?i)\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)\b`)

// intentExplicitMethods returns the upper-cased HTTP verbs named in s.
func intentExplicitMethods(s string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, m := range intentMethodRe.FindAllStringSubmatch(s, -1) {
		out[strings.ToUpper(m[1])] = struct{}{}
	}
	return out
}

// intentExplicitPaths returns the explicit URL paths named in s. Paths are
// case-sensitive (RFC 3986): /Admin and /admin are different routes. The root
// path is kept as an explicit route: a URL without a path targets "/", which
// is different work from "/admin".
func intentExplicitPaths(s string) map[string]struct{} {
	out := map[string]struct{}{}
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		out[p] = struct{}{}
	}
	for _, m := range urlPathExtractRe.FindAllStringSubmatchIndex(s, -1) {
		host, path, bare := "", "", ""
		if m[2] >= 0 {
			host = s[m[2]:m[3]]
		}
		if m[4] >= 0 {
			path = s[m[4]:m[5]]
		}
		if len(m) > 6 && m[6] >= 0 {
			bare = s[m[6]:m[7]]
		}
		p := path
		if p == "" {
			p = bare
		}
		// A URL with no path targets the root route, but a match that stops
		// before ":port" is incomplete: the port regex below adds its path.
		if p == "" && host != "" && (m[1] >= len(s) || s[m[1]] != ':') {
			p = "/"
		}
		add(p)
	}
	// urlPathExtractRe does not consume an explicit port, so a port-bearing
	// URL (https://app.test:8443/admin) yields no path there. Match those
	// directly so distinct routes on a non-default port stay distinct.
	for _, m := range intentPortURLRe.FindAllStringSubmatch(s, -1) {
		p := m[1]
		if p == "" {
			p = "/"
		}
		add(p)
	}
	for _, m := range intentSchemelessURLRe.FindAllStringSubmatch(s, -1) {
		if m[2] != "" {
			add(m[2])
		}
	}
	return out
}

// intentPortURLRe matches http(s) URLs carrying an explicit port (including
// bracketed IPv6 literals) and captures their path.
var intentPortURLRe = regexp.MustCompile(`(?i)https?://(?:\[[0-9a-f:.]+\]|[^\s/"'<>?:#]+):\d+(/[^\s"'<>?#]*)?`)

// intentHostURLRe extracts hosts from explicit http(s) URLs so multi-host
// summaries compare their complete named-host sets.
var intentHostURLRe = regexp.MustCompile(`(?i)https?://(\[[0-9a-f:.]+\]|[^\s/"'<>?:#]+)(?::\d+)?`)

func intentExplicitHosts(s string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, m := range intentHostURLRe.FindAllStringSubmatch(s, -1) {
		out[strings.ToLower(m[1])] = struct{}{}
	}
	return out
}

// intentVulnClasses collects every recognized vulnerability class mentioned in
// low so multi-class directions (e.g. "SSRF and XSS" vs "SSRF and SQLi") stay
// distinct in duplicate matching.
func intentVulnClasses(low string) map[string]struct{} {
	out := map[string]struct{}{}
	if containsWord(low, "rce", "cmdi") || containsAny(low, "command injection", "command_injection", "code execution", "code_execution") {
		out["rce"] = struct{}{}
	}
	if containsWord(low, "lfi") || containsAny(low, "path traversal", "path_traversal", "arbitrary file read", "file_read", "file read", "directory traversal", "directory_traversal") {
		out["file_read"] = struct{}{}
	}
	if containsWord(low, "ssrf") || containsAny(low, "server-side request forgery", "server_side_request_forgery") {
		out["ssrf"] = struct{}{}
	}
	if containsWord(low, "sqli") || containsAny(low, "sql injection", "sql_injection") {
		out["sqli"] = struct{}{}
	}
	if containsWord(low, "xss") || containsAny(low, "cross-site scripting", "cross_site_scripting") {
		out["xss"] = struct{}{}
	}
	if containsWord(low, "csrf", "xsrf") || containsAny(low, "cross-site request forgery", "cross_site_request_forgery") {
		out["csrf"] = struct{}{}
	}
	if containsWord(low, "bola", "idor") || containsAny(low, "broken object", "broken_object") {
		out["bola"] = struct{}{}
	}
	if containsAny(low, "upload", "unrestricted file", "unrestricted_file") {
		out["upload"] = struct{}{}
	}
	return out
}

// intentSchemelessURLRe matches bare host/path references (DNS names with a dot,
// IPv4 literals, or bracketed IPv6 literals, ignoring prose like "read/write").
var intentSchemelessURLRe = regexp.MustCompile(`(?i)(?:^|[\s"'(\[])((?:(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}|\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f:.]+\])(?::\d{1,5})?)(/[^\s"'<>?#)\]]*)`)

// intentURLTargetRe captures scheme, host (including bracketed IPv6), optional
// explicit port, and optional path from an explicit http(s) URL.
var intentURLTargetRe = regexp.MustCompile(`(?i)(https?)://(\[[0-9a-f:.]+\]|[^\s/"'<>?:#]+)(?::(\d{1,5}))?(/[^\s"'<>?#]*)?`)

func effectiveURLPort(scheme, port string) string {
	if port != "" {
		return port
	}
	if strings.EqualFold(scheme, "https") {
		return "443"
	}
	return "80"
}

// intentExplicitEndpoints returns lower-cased host:effectivePort endpoints for
// every explicit http(s) URL in s, so default-port URLs match their explicit
// equivalents (https://app.test == https://app.test:443) while differing from
// non-default ports (https://app.test:8443).
func intentExplicitEndpoints(s string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, m := range intentURLTargetRe.FindAllStringSubmatch(s, -1) {
		out[strings.ToLower(m[2])+":"+effectiveURLPort(m[1], m[3])] = struct{}{}
	}
	return out
}

// intentMethodRouteRe pairs an explicit HTTP method with the route immediately
// following it (including any query string) so swapped method/route or
// route/query combinations remain distinct.
var intentMethodRouteRe = regexp.MustCompile(`(?i)\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+((?:https?://[^\s"'<>?#]+)?/[^\s"'<>?#]*)(\?[^\s"'<>#]*)?`)

func normalizeMethodRoute(raw, query string) string {
	route := raw
	if strings.HasPrefix(strings.ToLower(route), "http://") || strings.HasPrefix(strings.ToLower(route), "https://") {
		if schemeEnd := strings.Index(route, "://"); schemeEnd >= 0 {
			scheme := strings.ToLower(route[:schemeEnd])
			rest := route[schemeEnd+3:]
			slash := strings.IndexByte(rest, '/')
			if slash >= 0 {
				route = scheme + "://" + strings.ToLower(rest[:slash]) + rest[slash:]
			} else {
				route = scheme + "://" + strings.ToLower(rest)
			}
		}
	}
	if query != "" {
		route += intentURLQueryNames(query)
	}
	return route
}

func intentExplicitMethodRoutes(s string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, m := range intentMethodRouteRe.FindAllStringSubmatch(s, -1) {
		out[strings.ToUpper(m[1])+" "+normalizeMethodRoute(m[2], m[3])] = struct{}{}
	}
	return out
}

// intentURLQueryNames extracts sorted, unique, case-sensitive query parameter
// names from a query suffix starting with '?'.
func intentURLQueryNames(q string) string {
	seen := map[string]struct{}{}
	var names []string
	for _, m := range intentQueryParamRe.FindAllStringSubmatch(q, -1) {
		if _, ok := seen[m[1]]; !ok {
			seen[m[1]] = struct{}{}
			names = append(names, m[1])
		}
	}
	if len(names) == 0 {
		return ""
	}
	sort.Strings(names)
	return "?" + strings.Join(names, "&")
}

// intentExplicitURLTargets returns normalized host:effectivePort+path[?params]
// tuples (plus non-overlapping scheme-less host/path[?params] targets) so
// swapped host/path or path/param pairs stay distinct while reordered identical
// sets match.
func intentExplicitURLTargets(s string) map[string]struct{} {
	out := map[string]struct{}{}
	var spans [][2]int
	for _, idx := range intentURLTargetRe.FindAllStringSubmatchIndex(s, -1) {
		spans = append(spans, [2]int{idx[0], idx[1]})
		scheme := s[idx[2]:idx[3]]
		host := s[idx[4]:idx[5]]
		port := ""
		if idx[6] >= 0 {
			port = s[idx[6]:idx[7]]
		}
		p := "/"
		if idx[8] >= 0 && idx[9] > idx[8] {
			p = s[idx[8]:idx[9]]
		}
		qs := ""
		if idx[1] < len(s) && s[idx[1]] == '?' {
			end := idx[1]
			for end < len(s) && !strings.ContainsRune(" \t\r\n\"'<>#)]", rune(s[end])) {
				end++
			}
			qs = intentURLQueryNames(s[idx[1]:end])
		}
		out[strings.ToLower(host)+":"+effectiveURLPort(scheme, port)+p+qs] = struct{}{}
	}
	for _, idx := range intentSchemelessURLRe.FindAllStringSubmatchIndex(s, -1) {
		start, end := idx[2], idx[5]
		overlaps := false
		for _, sp := range spans {
			if start < sp[1] && end > sp[0] {
				overlaps = true
				break
			}
		}
		if overlaps {
			continue
		}
		host := s[idx[2]:idx[3]]
		p := "/"
		if idx[4] >= 0 && idx[5] > idx[4] {
			p = s[idx[4]:idx[5]]
		}
		qs := ""
		if end < len(s) && s[end] == '?' {
			qend := end
			for qend < len(s) && !strings.ContainsRune(" \t\r\n\"'<>#)]", rune(s[qend])) {
				qend++
			}
			qs = intentURLQueryNames(s[end:qend])
		}
		out[strings.ToLower(host)+p+qs] = struct{}{}
	}
	return out
}

// intentQueryParamRe matches an explicit query parameter name in a URL.
var intentQueryParamRe = regexp.MustCompile(`[?&]([A-Za-z0-9_][A-Za-z0-9_.\[\]-]*)=`)

// intentExplicitQueryParams returns the query parameter names a summary names.
// Parameter names are case-sensitive: ?Name= and ?name= are different inputs.
// Distinct parameter targets are different work even when the path and wording
// agree ("?name=alice" vs "?email=alice").
func intentExplicitQueryParams(s string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, m := range intentQueryParamRe.FindAllStringSubmatch(s, -1) {
		out[m[1]] = struct{}{}
	}
	return out
}

// intentActorLabeledRe matches an explicitly labeled acting identity
// (actor: alice, user=bob@example.com, identity: carol).
var intentActorLabeledRe = regexp.MustCompile(`(?i)\b(?:actor|user|identity)\s*[:=]\s*([a-z0-9][a-z0-9._+-]*(?:@[a-z0-9-]+(?:\.[a-z0-9-]+)*)?)`)

// intentActorTrailingRe matches "as <actor>" at the end of a direction summary
// or before a trailing purpose/clause delimiter, excluding sentence punctuation.
var intentActorTrailingRe = regexp.MustCompile(`(?i)\bas\s+([a-z0-9][a-z0-9._+-]*(?:@[a-z0-9-]+(?:\.[a-z0-9-]+)*)?)(?:\s+(?:to|for|in|on|at|with|via|when|after|before)\b|[.,;:]\s|\.?$)`)

// intentExplicitActors returns the acting identities a summary names.
func intentExplicitActors(s string) map[string]struct{} {
	out := map[string]struct{}{}
	add := func(a string) {
		a = strings.ToLower(strings.TrimSpace(a))
		switch a {
		case "", "a", "an", "the", "soon", "possible", "well":
			return
		}
		out[a] = struct{}{}
	}
	for _, m := range intentActorLabeledRe.FindAllStringSubmatch(s, -1) {
		add(m[1])
	}
	for _, m := range intentActorTrailingRe.FindAllStringSubmatch(s, -1) {
		add(m[1])
	}
	return out
}

// explicitSetsConflict reports whether two sides both name a non-empty set of
// explicit methods or paths and share none of them.
func explicitSetsConflict(a, b map[string]struct{}) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	for v := range a {
		if _, ok := b[v]; ok {
			return false
		}
	}
	return true
}

func explicitMethodsConflict(a, b map[string]struct{}) bool { return explicitSetsConflict(a, b) }
func explicitPathsConflict(a, b map[string]struct{}) bool   { return explicitSetsConflict(a, b) }

// explicitSetsDiffer reports whether both sides name explicit targets and the
// complete sets differ: one shared target does not make the work the same
// ("?page=1&name=alice" vs "?page=1&email=alice"). It is for the duplicate
// callers; the stagnation matcher keeps the intersection test, which answers
// whether the two directions can be the same work at all.
func explicitSetsDiffer(a, b map[string]struct{}) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	if len(a) != len(b) {
		return true
	}
	for v := range a {
		if _, ok := b[v]; !ok {
			return true
		}
	}
	return false
}

// nearDuplicateSimilarity is the token Dice coefficient at which two intent
// summaries count as the same direction worded differently. High on purpose:
// "fuzz login for SQLi" and "fuzz login for XSS" share most tokens but are
// different work.
const nearDuplicateSimilarity = 0.8

// directionTokens splits a summary into a set of comparable tokens: lower
// case, alphanumeric runs only, digit runs collapsed to '#', single characters
// dropped. Set semantics make word order and repetition irrelevant.
func directionTokens(s string) map[string]struct{} {
	out := map[string]struct{}{}
	var b strings.Builder
	flush := func() {
		if b.Len() == 0 {
			return
		}
		tok := b.String()
		b.Reset()
		if len(tok) < 2 {
			return
		}
		out[tok] = struct{}{}
	}
	digit := false
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r)
			digit = false
		case r >= '0' && r <= '9':
			if !digit {
				b.WriteByte('#')
			}
			digit = true
		default:
			flush()
			digit = false
		}
	}
	flush()
	return out
}

// tokenDice is the Dice coefficient of two token sets: 2|A∩B|/(|A|+|B|).
func tokenDice(a, b map[string]struct{}) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	inter := 0
	for tok := range a {
		if _, ok := b[tok]; ok {
			inter++
		}
	}
	return 2 * float64(inter) / float64(len(a)+len(b))
}

// duplicateIntentContext is the in-flight state of one add_intent batch,
// loaded once (intents + their lineage edges) instead of once per item, and
// extended with each intent the batch creates so items cannot duplicate each
// other.
type duplicateIntentContext struct {
	existing  []*db.Node
	parentsOf map[int64][]int64
}

// loadDuplicateIntentContext reads the in-flight intents and their derived_from
// parents. A read failure fails open (nil context): dedup must never block
// planning when the store itself is the problem.
func (t *ToolSet) loadDuplicateIntentContext() *duplicateIntentContext {
	if t == nil || t.ts == nil {
		return nil
	}
	// The store is already scoped to this task's exploration graph, so no
	// task id is needed here (unlike the lease check, which keys leases by
	// task id).
	ns, err := t.ts.ListAllByKind(db.KindIntent, 100)
	if err != nil {
		slog.Warn("[add_intent] duplicate check skipped: intent list failed", "error", err)
		return nil
	}
	ctx := &duplicateIntentContext{existing: ns, parentsOf: map[int64][]int64{}}
	ids := make([]int64, 0, len(ns))
	for _, n := range ns {
		if isInFlightIntentState(n.State) {
			ids = append(ids, n.ID)
		}
	}
	if len(ids) == 0 {
		return ctx
	}
	edges, err := t.ts.EdgesTouching(ids)
	if err != nil {
		slog.Warn("[add_intent] duplicate check skipped: edge list failed", "error", err)
		return nil
	}
	for _, e := range edges {
		if e.Rel == db.RelDerivedFrom {
			ctx.parentsOf[e.To] = append(ctx.parentsOf[e.To], e.From)
		}
	}
	return ctx
}

// remember adds a just-created intent to the batch context so the next items
// are checked against it too.
func (c *duplicateIntentContext) remember(id int64, payload map[string]any, parents []int64) {
	if c == nil || id <= 0 {
		return
	}
	raw, _ := json.Marshal(payload)
	c.existing = append(c.existing, &db.Node{ID: id, Kind: db.KindIntent, State: "open", Payload: raw})
	if len(parents) > 0 {
		c.parentsOf[id] = append(c.parentsOf[id], parents...)
	}
}

// checkDuplicateIntent refuses an add_intent direction that duplicates an
// in-flight intent (#1193: the planner dispatched two workers on the same
// PoC because dedup was prompt-only). It loads the in-flight state for this
// one call; batches share one context through checkDuplicateIntentAgainst.
func (t *ToolSet) checkDuplicateIntent(it intentItem) error {
	return t.checkDuplicateIntentAgainst(it, nil)
}

// checkDuplicateIntentAgainst is checkDuplicateIntent with a pre-loaded batch
// context (nil = load one now).
func (t *ToolSet) checkDuplicateIntentAgainst(it intentItem, dup *duplicateIntentContext) error {
	if t == nil || t.ts == nil {
		return nil
	}
	if dup == nil {
		dup = t.loadDuplicateIntentContext()
	}
	if dup == nil {
		return nil
	}
	node := findDuplicateIntent(it.Summary, pidList(it.AssetIDs), pidList(it.ParentIDs), dup.existing, dup.parentsOf)
	if node == nil {
		return nil
	}
	return fmt.Errorf("intent duplicates in-flight intent #%d (%q): same direction on the same target; extend intent #%d with steer_work or send_worker_message instead of dispatching a near-duplicate", node.ID, intentPayloadSummary(node), node.ID)
}
