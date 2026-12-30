package server

import (
	"log"
	"net"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// operatorConfigScopeTargets extracts approved-scope targets from explicit
// operator configuration supplied at task creation: enabled allow intercept
// rules and credential domains. Each rule keeps its match kind: an
// exact_domain rule (or a credential domain) approves only that host, a
// domain_suffix rule approves the suffix, a cidr rule approves the whole
// network, and an exact_ip rule approves that address. URL and fuzzy rules
// seed nothing: they match narrower (or differently) than a host grant, so
// converting them would widen egress beyond what the operator configured.
// Free-text task name/description/goal are deliberately not mined here —
// seedInitialOperatorScope already seeds the goal host narrowly, and
// auto-approving every domain mentioned in prose would widen egress beyond
// what the operator asked for.
func operatorConfigScopeTargets(rules []db.TaskInterceptRuleInput, creds []taskCredentialReq) [][2]string {
	seen := map[string]bool{}
	var out [][2]string
	add := func(kind, value string) {
		key := kind + ":" + value
		if value == "" || seen[key] {
			return
		}
		seen[key] = true
		out = append(out, [2]string{kind, value})
	}
	// addHost seeds one configured host under the given scope kind
	// ("exact_host" for a single host, "root_domain" for a suffix). An IP
	// literal seeds as ip scope either way.
	addHost := func(host, kind string) {
		if i := strings.Index(host, "://"); i >= 0 {
			host = host[i+3:]
		}
		if i := strings.IndexAny(host, "/?#"); i >= 0 {
			host = host[:i]
		}
		host = db.DomainKey(strings.Trim(host, ".,;:()[]{}<>\"'"))
		if host == "" {
			return
		}
		if net.ParseIP(host) != nil {
			add("ip", host)
			return
		}
		add(kind, host)
	}
	for _, r := range rules {
		if !r.Enabled || r.Action != "allow" {
			continue
		}
		pattern := strings.TrimSpace(r.Pattern)
		switch r.Kind {
		case "exact_domain":
			// Only the configured host, not its children: a subdomain scope
			// row exports as a suffix grant (db/task_scope_egress.go).
			addHost(pattern, "exact_host")
		case "domain_suffix":
			addHost(db.DomainOfSuffix(pattern), "root_domain")
		case "cidr":
			// Keep the prefix: seeding only the network address would leave
			// the rest of the configured range without a grant.
			add("cidr", pattern)
		case "exact_ip":
			add("ip", pattern)
		default:
			// exact_url / fuzzy_*: no host-level grant preserves the rule's
			// restriction, so seed nothing and let the banner ask.
		}
	}
	for _, c := range creds {
		addHost(c.Domain, "exact_host")
	}
	return out
}

// seedOperatorConfigScope approves the operator-configured targets of a
// freshly created task before workers start, so the operator is never asked
// to approve a host they configured themselves.
func (s *Server) seedOperatorConfigScope(t *Task, rules []db.TaskInterceptRuleInput, creds []taskCredentialReq) {
	if s == nil || s.m == nil || t == nil {
		return
	}
	as := s.m.Assets()
	if as == nil {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	for _, tgt := range operatorConfigScopeTargets(rules, creds) {
		if _, err := as.AddOperatorScope(taskID, tgt[0], tgt[1], "operator-configured at task creation"); err != nil {
			log.Printf("[task] operator config scope %s=%s: %v", tgt[0], tgt[1], err)
		}
	}
}
