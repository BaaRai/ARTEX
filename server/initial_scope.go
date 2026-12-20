package server

import (
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

func isDisallowedGoalHost(host string) bool {
	h := db.DomainKey(host)
	return h == "" ||
		h == "localhost" ||
		strings.HasSuffix(h, ".localhost") ||
		h == "localdomain" ||
		strings.HasSuffix(h, ".localdomain")
}

// parseInitialGoalTarget extracts at most one primary exact-host target from
// an operator-submitted task Goal. It intentionally ignores wildcards, CIDR
// ranges, email addresses, loopback aliases, and secondary URLs in pasted text.
func parseInitialGoalTarget(goal string, appScopes map[string]bool, androidTask bool) (kind, value, targetURL string, ok bool) {
	goal = strings.TrimSpace(goal)
	if goal == "" {
		return "", "", "", false
	}

	if m := reURL.FindString(goal); m != "" {
		m = trimURLTail(m)
		u, err := url.Parse(m)
		if err != nil || u.Host == "" {
			return "", "", "", false
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return "", "", "", false
		}
		if strings.ContainsAny(u.Host, "* \t\r\n") {
			return "", "", "", false
		}
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if host == "" {
			return "", "", "", false
		}
		if net.ParseIP(host) != nil {
			return "ip", host, m, true
		}
		if strings.ContainsAny(host, ":%") || isDisallowedGoalHost(host) || appScopes[host] {
			return "", "", "", false
		}
		return "subdomain", host, m, true
	}

	for _, idx := range reIPPort.FindAllStringSubmatchIndex(goal, -1) {
		matchEnd := idx[1]
		if matchEnd < len(goal) && goal[matchEnd] == '/' {
			// Skip CIDR ranges (e.g. 10.20.30.0/24): never guess or grant a prefix.
			continue
		}
		host := goal[idx[2]:idx[3]]
		if net.ParseIP(host) == nil {
			continue
		}
		portStr := ""
		if idx[4] >= 0 && idx[5] >= 0 {
			portStr = goal[idx[4]:idx[5]]
		}
		port := portOr(portStr, 80)
		scheme := schemeForPort(port)
		u := scheme + "://" + host
		if !(scheme == "https" && port == 443) && !(scheme == "http" && port == 80) {
			u += ":" + strconv.Itoa(port)
		}
		return "ip", host, u, true
	}

	for _, idx := range reDomain.FindAllStringSubmatchIndex(goal, -1) {
		hostStart, hostEnd := idx[2], idx[3]
		before := goal[:hostStart]
		if strings.HasSuffix(before, "*.") || strings.HasSuffix(before, "@") || strings.HasSuffix(before, ".") {
			continue
		}
		host := strings.ToLower(goal[hostStart:hostEnd])
		portStr := ""
		if idx[4] >= 0 && idx[5] >= 0 {
			portStr = goal[idx[4]:idx[5]]
		}
		if isExcludedDomainCandidate(goal, hostStart, hostEnd, host, portStr, appScopes, androidTask) {
			continue
		}
		if isDisallowedGoalHost(host) {
			return "", "", "", false
		}
		scheme := "https"
		port := 443
		if portStr != "" {
			port = portOr(portStr, 443)
			scheme = schemeForPort(port)
		}
		u := scheme + "://" + host
		if !(scheme == "https" && port == 443) && !(scheme == "http" && port == 80) {
			u += ":" + strconv.Itoa(port)
		}
		return "subdomain", host, u, true
	}

	return "", "", "", false
}

// seedInitialOperatorScope grants an initial exact-host operator scope row from
// the primary target of an operator-submitted Goal when the task has no linked
// company or existing manual scope. Must only be called from operator HTTP task
// creation (createTask), never from LLM-triggered paths such as spawn_task.
func (s *Server) seedInitialOperatorScope(t *Task, goal string, hasCompanyScope bool) {
	if s == nil || s.m == nil || t == nil || hasCompanyScope {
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
	var appScopes map[string]bool
	androidTask := strings.EqualFold(t.CoverageProfile, "android_apk")
	if rows, err := as.ListTaskScope(taskID); err == nil {
		for _, row := range rows {
			if row.Kind == "app" && strings.TrimSpace(row.Value) != "" {
				if appScopes == nil {
					appScopes = map[string]bool{}
				}
				appScopes[strings.ToLower(strings.TrimSpace(row.Value))] = true
				androidTask = true
			}
		}
	}
	kind, value, targetURL, ok := parseInitialGoalTarget(goal, appScopes, androidTask)
	if !ok {
		return
	}
	if gw := s.llmHost(); gw != "" && strings.EqualFold(value, gw) {
		log.Printf("[seed] task %s: refusing initial operator scope for LLM gateway host %q", t.ID, value)
		return
	}
	seeded, err := as.SeedInitialGoalOperatorScope(taskID, kind, value, targetURL, "initial target from task goal")
	if err != nil {
		log.Printf("[seed] task %s: initial operator scope skipped: %v", t.ID, err)
		return
	}
	if seeded {
		log.Printf("[seed] task %s: initial operator scope seeded (%s=%s)", t.ID, kind, value)
	}
}
