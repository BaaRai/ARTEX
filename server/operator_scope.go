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
// rules and credential domains. A wildcard allow rule (*.example.com)
// approves the root domain; any other host approves only itself. Free-text
// task name/description/goal are deliberately not mined here —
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
	addHost := func(host string, wildcard bool) {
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
		if wildcard {
			add("root_domain", host)
			return
		}
		// An explicitly configured host approves only itself, matching the
		// exact-host seeding of the goal target.
		add("subdomain", host)
	}
	for _, r := range rules {
		if r.Enabled && r.Action == "allow" {
			pattern := strings.TrimSpace(r.Pattern)
			addHost(strings.TrimPrefix(pattern, "*."), strings.HasPrefix(pattern, "*."))
		}
	}
	for _, c := range creds {
		addHost(c.Domain, false)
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
