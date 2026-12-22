package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// egressStatus reports why a host can or cannot be reached without connecting:
// the current scope decision, operator block rules, runner hard denies and the
// sandbox proxy's most recent refusals for this task.
func (t *ToolSet) egressStatus() actool.CoreTool {
	schema := obj(map[string]any{
		"host": str("Optional hostname or literal IP to check, without scheme, port, path, wildcard or CIDR."),
	})
	schema["additionalProperties"] = false
	return readTool("egress_status",
		"Report the current egress state for this task without connecting: for a host, whether it is in the approved scope now, pending operator approval, refused by an operator block rule or by a runner hard deny; plus the sandbox proxy's recent refusals (approved_now / no_dns_address / not_approved). Use it to tell a scope refusal apart from a network failure: it is not a connectivity test.",
		schema, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return t.egressStatusReport(ctx, in)
		})
}

func (t *ToolSet) egressStatusReport(ctx context.Context, in json.RawMessage) (actool.Result, error) {
	var args struct {
		Host string `json:"host"`
	}
	dec := json.NewDecoder(bytes.NewReader(in))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&args); err != nil {
		return actool.Errorf("EGRESS_INVALID_INPUT: " + err.Error()), nil
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return actool.Errorf("EGRESS_INVALID_INPUT: expected one JSON object"), nil
	}
	args.Host = strings.TrimSpace(args.Host)
	result := map[string]any{"connection_attempted": false}

	// Recent refusals recorded by the sandbox proxy for this task.
	if t.egressDenials != nil && t.taskID > 0 {
		var recent []string
		for _, h := range t.egressDenials(t.taskID) {
			host, ok := EgressDenialHost(h.Host)
			if !ok {
				continue
			}
			state := "not_approved"
			switch {
			case h.Unresolved:
				state = "no_dns_address"
			case h.Approved:
				state = "approved_now"
			}
			recent = append(recent, fmt.Sprintf("%s %s last_deny=%s", state, host, h.LastDeny))
		}
		result["recent_denials"] = recent
	}

	host := args.Host
	if host == "" {
		return jsonResult(result)
	}
	canonical, err := db.ValidInterceptDomain(host)
	if ip, ierr := netip.ParseAddr(host); ierr == nil && ip.Zone() == "" {
		canonical, err = ip.Unmap().String(), nil
	}
	if err != nil {
		return actool.Errorf("EGRESS_INVALID_INPUT: host must be a DNS name or literal IP (no URL, port, wildcard or CIDR)"), nil
	}
	target, valid := intercept.NormalizeTarget(canonical)
	if !valid {
		return actool.Errorf("EGRESS_INVALID_INPUT: invalid hostname or IP"), nil
	}
	host = target.Host
	result["host"] = host

	if !SandboxRequired() {
		result["status"] = "policy_unavailable"
		result["next_action"] = "no mandatory sandbox is active, so there is no egress policy to consult"
		return jsonResult(result)
	}
	info, ierr := CurrentSandboxRunInfo(ctx)
	if ierr != nil || t.taskID <= 0 || info.TaskID != fmt.Sprint(t.taskID) {
		result["status"] = "policy_unavailable"
		result["next_action"] = "current task policy is unavailable; do not diagnose or bypass the network"
		return jsonResult(result)
	}
	policy := SandboxEgressPolicyFor(info)
	if addr, aerr := netip.ParseAddr(host); aerr == nil && (sandbox.IsNeverAllowedIP(addr) || policy.DeniedByNever(addr)) {
		result["status"] = "denied_hard"
		result["next_action"] = "runner hard-deny policy blocks this address even with operator scope approval; do not request approval, retry or bypass"
		return jsonResult(result)
	}
	if info.NetworkAccessRules != nil {
		rules, rerr := info.NetworkAccessRules(ctx)
		if rerr != nil {
			// Without the rules a block rule cannot be ruled out: claiming
			// in_scope here would send the worker into a denied target.
			result["status"] = "policy_unavailable"
			result["next_action"] = "could not read the operator network rules; do not diagnose or bypass the network"
			return jsonResult(result)
		}
		domains, ips := []string{}, []string{}
		if addr, aerr := netip.ParseAddr(host); aerr == nil {
			ips = []string{host}
			// A NAT64 address reaches the IPv4 address it carries, and the
			// runtime deny matching decodes it: an exact_ip or CIDR block
			// written for that IPv4 address applies here too.
			if v4, ok := sandbox.NAT64IPv4(addr); ok {
				ips = append(ips, v4.String())
			}
		} else {
			domains = []string{host}
		}
		if _, _, hit := db.MatchAssetInterceptRules(rules, domains, ips, nil); hit {
			result["status"] = "denied_block_rule"
			result["next_action"] = "an operator block rule applies; stop accessing this destination and do not request it again unless the operator changes the policy"
			return jsonResult(result)
		}
	}
	if policy.HostInScope(host) {
		result["status"] = "in_scope"
		result["next_action"] = "the approved scope covers this host now; if an earlier command was refused, retry it once"
		return jsonResult(result)
	}
	result["status"] = "not_in_scope"
	result["next_action"] = "the host is outside the approved scope: call network_access once to record a request, or ask the operator to approve it in Task Scope; do not conclude the host is down"
	return jsonResult(result)
}
