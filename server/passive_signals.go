package server

import (
	"context"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

const (
	passiveSignalMaxHosts      = 16
	passiveSignalPerHostLimit  = 15
	passiveSignalPlannerCap    = 10
	passiveSignalQueryDeadline = 2 * time.Second
)

// taskPassiveTrafficSignals extracts top high- and medium-severity passive
// signals from recorded traffic across the task's declared scope hosts only
// (never target-derived auto-scope rows or third-party hosts).
func (s *Server) taskPassiveTrafficSignals(taskID int64) []agent.PassiveSignalSummary {
	if s == nil || s.m == nil || s.m.traffic == nil || s.m.pg == nil || taskID <= 0 {
		return nil
	}
	hosts := s.declaredScopeHostsForSignals(taskID)
	if len(hosts) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), passiveSignalQueryDeadline)
	defer cancel()

	var collected []agent.PassiveSignalSummary
	for _, host := range hosts {
		if ctx.Err() != nil {
			break
		}
		rep, err := s.m.traffic.Signals(ctx, host, passiveSignalPerHostLimit)
		if err != nil || len(rep.Signals) == 0 {
			continue
		}
		for _, sig := range rep.Signals {
			if sig.Severity != "high" && sig.Severity != "medium" {
				continue
			}
			collected = append(collected, agent.PassiveSignalSummary{
				Host:     sig.Host,
				Severity: sig.Severity,
				Kind:     sig.Kind,
				Method:   sig.Method,
				Template: sig.Template,
				Param:    sig.Param,
				Context:  sig.Context,
				Detail:   sig.Detail,
				Count:    sig.Count,
				SampleID: sig.SampleID,
			})
		}
	}
	if len(collected) == 0 {
		return nil
	}
	rank := func(sev string) int {
		if sev == "high" {
			return 0
		}
		return 1
	}
	sort.Slice(collected, func(i, j int) bool {
		if rank(collected[i].Severity) != rank(collected[j].Severity) {
			return rank(collected[i].Severity) < rank(collected[j].Severity)
		}
		if collected[i].Count != collected[j].Count {
			return collected[i].Count > collected[j].Count
		}
		if collected[i].Host != collected[j].Host {
			return collected[i].Host < collected[j].Host
		}
		if collected[i].Kind != collected[j].Kind {
			return collected[i].Kind < collected[j].Kind
		}
		return collected[i].Template < collected[j].Template
	})
	if len(collected) > passiveSignalPlannerCap {
		collected = collected[:passiveSignalPlannerCap]
	}
	return collected
}

func (s *Server) declaredScopeHostsForSignals(taskID int64) []string {
	var grants []db.ScopeEgress
	var scopeRows []db.TaskScope
	if s.m.pg != nil {
		grants, _ = s.m.pg.TaskEgressGrants(taskID)
	}
	if s.m.assets != nil {
		scopeRows, _ = s.m.assets.ListTaskScope(taskID)
	}
	return extractDeclaredSignalHosts(grants, scopeRows)
}

func extractDeclaredSignalHosts(grants []db.ScopeEgress, scopeRows []db.TaskScope) []string {
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		if len(out) >= passiveSignalMaxHosts {
			return
		}
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if h == "" || strings.ContainsAny(h, "/*? ") || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	addSingleHostCIDR := func(raw string) {
		if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil && p.IsSingleIP() {
			add(p.Addr().Unmap().String())
			return
		}
		if a, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
			add(a.Unmap().String())
		}
	}
	for _, g := range grants {
		switch g.Kind {
		case "domain":
			add(g.Value)
		case "cidr":
			addSingleHostCIDR(g.Value)
		}
	}
	for _, row := range scopeRows {
		// Never promote target-derived auto-scope rows into planner traffic scans.
		if strings.EqualFold(strings.TrimSpace(row.Source), "auto") {
			continue
		}
		switch row.Kind {
		case "root_domain", "subdomain":
			add(row.Domain)
		case "ip":
			addSingleHostCIDR(row.Net)
		}
	}
	return out
}
