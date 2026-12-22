package server

import (
	"context"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// egressDenialScanEntries bounds how many of the newest audit records the
// planner block reduces (the file read itself is capped at egressTailBytes).
const egressDenialScanEntries = 2000

// taskEgressDenials lists the hosts whose most recent connection attempt in the
// task's egress audit log was refused (deny, or resolve_failed for an in-scope name
// without an address), and whether the operator-approved egress
// grants cover each host now. The planner sees it every round, so a host
// refused before its scope was approved is retried rather than written off.
func (s *Server) taskEgressDenials(taskID int64) []agent.EgressDeniedHost {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return nil
	}
	id := strconv.FormatInt(taskID, 10)
	written, _, _, entries, _ := tailEgressLogN(s.m.dir, id, egressDenialScanEntries)
	if !written || len(entries) == 0 {
		return nil
	}
	// The scope the task's proxy is given now (taskSandboxRunInfoChecked): the
	// operator-approved grants and the task's enabled allow rules. A host is
	// approved now when that scope covers it, whichever of the two opened it.
	// A read error marks nothing approved.
	var grants []db.ScopeEgress
	var blockedByCurrentRules func(host string) bool
	if info, err := taskSandboxRunInfoChecked(s.m.pg, s.m.dir, id); err == nil {
		for _, d := range info.ScopeDomains {
			if host, ok := strings.CutPrefix(d, "="); ok && host != "" {
				grants = append(grants, db.ScopeEgress{Kind: "exact_host", Value: host})
				continue
			}
			grants = append(grants, db.ScopeEgress{Kind: "domain", Value: d})
		}
		for _, c := range info.ScopeCIDRs {
			grants = append(grants, db.ScopeEgress{Kind: "cidr", Value: c})
		}
		// Approval feedback must reflect the block policy as it stands now, not
		// the reason recorded when the refusal happened: a block the operator
		// has since disabled must stop holding the host unapproved, and a
		// newly enabled block must hold it back. When the current rules cannot
		// be read, egressDenials keeps its historical-reason fallback.
		readRules := info.NetworkAccessRules
		if readRules == nil {
			readRules = func(context.Context) ([]db.AssetInterceptRule, error) {
				global, rerr := s.m.pg.ListAssetInterceptRules()
				if rerr != nil {
					return nil, rerr
				}
				block, _, rerr := s.m.pg.Assets().TaskInterceptRulesSplit(taskID)
				if rerr != nil {
					return nil, rerr
				}
				return append(global, block...), nil
			}
		}
		if rules, rerr := readRules(context.Background()); rerr == nil {
			blockedByCurrentRules = func(host string) bool {
				var domains, ips []string
				if _, perr := netip.ParseAddr(strings.Trim(host, "[]")); perr == nil {
					ips = []string{host}
				} else {
					domains = []string{host}
				}
				_, _, hit := db.MatchAssetInterceptRules(rules, domains, ips, nil)
				return hit
			}
		}
	}
	out := egressDenials(entries, grants)
	if blockedByCurrentRules != nil {
		for i := range out {
			out[i].Approved = egressGranted(out[i].Host, grants) && !blockedByCurrentRules(out[i].Host)
		}
	}
	return out
}

// egressDenials reduces the audit entries (oldest first) to the hosts whose
// last decision is a deny or a resolve_failed and marks the ones the grants cover.
func egressDenials(entries []sandbox.EgressLogEntry, grants []db.ScopeEgress) []agent.EgressDeniedHost {
	type last struct {
		decision, reason, ts string
	}
	latest := map[string]last{}
	for _, e := range entries {
		// The proxy logs the destination as the worker sent it: a record
		// whose host is not a host name never reaches the planner.
		h, ok := agent.EgressDenialHost(e.Host)
		if !ok {
			continue
		}
		latest[h] = last{decision: e.Decision, reason: e.Reason, ts: e.TS}
	}
	var out []agent.EgressDeniedHost
	for h, l := range latest {
		// An operator block rule outranks a scope grant: the host would be
		// refused again, so it must not be advertised as approved_now.
		approved := !strings.Contains(l.reason, sandbox.EgressReasonDenyRule) && egressGranted(h, grants)
		switch l.decision {
		case "deny":
			out = append(out, agent.EgressDeniedHost{Host: h, LastDeny: l.ts, Approved: approved})
		case sandbox.EgressDecisionResolveFailed:
			out = append(out, agent.EgressDeniedHost{Host: h, LastDeny: l.ts, Approved: approved, Unresolved: true})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastDeny != out[j].LastDeny {
			return out[i].LastDeny > out[j].LastDeny
		}
		return out[i].Host < out[j].Host
	})
	return out
}

// egressGranted reports whether host falls inside an approved grant: a domain
// grant covers the domain and its subdomains, a CIDR grant covers literal IPs.
// An address the proxy never connects to, whatever the scope
// (sandbox.IsNeverAllowedIP: loopback, link-local, cloud metadata), is never
// granted: marking it approved would have the planner retry it for ever.
func egressGranted(host string, grants []db.ScopeEgress) bool {
	ip, ipErr := netip.ParseAddr(strings.Trim(host, "[]"))
	if ipErr == nil && sandbox.IsNeverAllowedIP(ip) {
		return false
	}
	for _, g := range grants {
		switch g.Kind {
		case "exact_host":
			d := strings.TrimSuffix(strings.ToLower(g.Value), ".")
			if d != "" && ipErr != nil && host == d {
				return true
			}
		case "domain":
			d := strings.TrimSuffix(strings.ToLower(g.Value), ".")
			if d != "" && ipErr != nil && (host == d || strings.HasSuffix(host, "."+d)) {
				return true
			}
		case "cidr":
			if ipErr != nil {
				continue
			}
			p, err := netip.ParsePrefix(g.Value)
			if err != nil {
				if a, aerr := netip.ParseAddr(g.Value); aerr == nil {
					p = netip.PrefixFrom(a, a.BitLen())
				} else {
					continue
				}
			}
			// A mapped prefix (::ffff:192.0.2.0/120) covers the native address
			// it encodes; the runtime policy unmaps it the same way.
			if p.Addr().Is4In6() && p.Bits() >= 96 {
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			if p.Contains(ip.Unmap()) {
				return true
			}
		}
	}
	return false
}
