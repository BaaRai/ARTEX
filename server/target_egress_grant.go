package server

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// egressGrantErrorLabel is what the decide response shows when the operator
// asked to grant egress and the write failed. The raw error stays in the log.
const egressGrantErrorLabel = "The target was approved, but its egress grant could not be written."

const egressGrantReason = "target-gate approval"

type egressScopeEntry struct {
	kind  string
	value string
}

// egressScopeFromTarget is the task scope a pinned target approval may grant.
// A hostname is an exact host. A subdomain or root_domain row would be read
// back as a suffix, so approving a.example.test would also allow names under
// it. An address is a single host, the same form an operator scope row uses.
func egressScopeFromTarget(t db.InterceptTarget) []egressScopeEntry {
	if t.Outcome != "pinned" {
		return nil
	}
	var out []egressScopeEntry
	seen := map[string]bool{}
	add := func(kind, value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		key := kind + "\x00" + value
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, egressScopeEntry{kind: kind, value: value})
	}
	addTarget := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if pfx, err := netip.ParsePrefix(raw); err == nil {
			add("cidr", pfx.Masked().String())
			return
		}
		if ip := net.ParseIP(raw); ip != nil {
			add("ip", ip.String())
			return
		}
		add("exact_host", raw)
	}
	addTarget(t.Host)
	for _, raw := range t.PinnedIPs {
		addTarget(raw)
	}
	return out
}

// grantApprovedTargetEgress writes operator-approved task scope for a target
// approval that already succeeded. It reads the stored request only: a host
// in the decide body cannot widen the grant. A request that is not a target
// approval writes nothing. The proxy allowlist itself is unchanged; the next
// scope read picks these rows up the same way an operator scope row is picked up.
func (s *Server) grantApprovedTargetEgress(pendingID int64) ([]string, error) {
	pg := s.m.PG()
	if pg == nil {
		return nil, fmt.Errorf("egress grant %d: no database", pendingID)
	}
	detail, err := pg.GetInterceptDetail(pendingID)
	if err != nil {
		return nil, err
	}
	if detail == nil {
		return nil, fmt.Errorf("egress grant %d: approval not found", pendingID)
	}
	if detail.DecisionSource != "target" {
		return []string{}, nil
	}
	if detail.Status != "allowed" {
		return nil, fmt.Errorf("egress grant %d: status %q", pendingID, detail.Status)
	}
	if detail.TaskID == nil || strings.TrimSpace(*detail.TaskID) == "" {
		err := fmt.Errorf("egress grant %d: target approval is not tied to a task", pendingID)
		log.Printf("[intercept %d] %v", pendingID, err)
		return nil, err
	}
	taskID, err := strconv.ParseInt(strings.TrimSpace(*detail.TaskID), 10, 64)
	if err != nil || taskID <= 0 {
		err := fmt.Errorf("egress grant %d: task id %q", pendingID, strings.TrimSpace(*detail.TaskID))
		log.Printf("[intercept %d] %v", pendingID, err)
		return nil, err
	}
	as := s.m.Assets()
	if as == nil {
		err := fmt.Errorf("egress grant %d: asset store not enabled", pendingID)
		log.Printf("[intercept %d] %v", pendingID, err)
		return nil, err
	}
	if detail.Audit == nil {
		err := fmt.Errorf("egress grant %d: target approval has no audit", pendingID)
		log.Printf("[intercept %d] %v", pendingID, err)
		return nil, err
	}
	var granted []string
	seen := map[string]bool{}
	for _, target := range detail.Audit.Targets {
		for _, entry := range egressScopeFromTarget(target) {
			key := entry.kind + "\x00" + entry.value
			if seen[key] {
				continue
			}
			seen[key] = true
			if _, err := as.AddOperatorScope(taskID, entry.kind, entry.value, egressGrantReason); err != nil {
				log.Printf("[intercept %d] egress grant %s %s: %v", pendingID, entry.kind, entry.value, err)
				return granted, err
			}
			granted = append(granted, entry.value)
		}
	}
	if len(granted) == 0 {
		err := fmt.Errorf("egress grant %d: the approval pinned nothing that can be granted", pendingID)
		log.Printf("[intercept %d] %v", pendingID, err)
		return nil, err
	}
	return granted, nil
}

func egressGrantFields(granted []string, err error) ([]string, string) {
	if granted == nil {
		granted = []string{}
	}
	if err != nil {
		return granted, egressGrantErrorLabel
	}
	return granted, ""
}

func applyEgressGrant(resp map[string]any, granted []string, err error) {
	granted, label := egressGrantFields(granted, err)
	resp["egress_granted"] = granted
	if label != "" {
		resp["egress_error"] = label
	}
}
