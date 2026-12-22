package server

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

var missingExecutableMessages = []*regexp.Regexp{
	regexp.MustCompile(`(?m)^(?:[^\r\n:]+/)?bash:\s+(?:line\s+\d+:\s+)?([^\s:]+):\s+command not found\s*$`),
	regexp.MustCompile(`(?m)^(?:[^\r\n:]+/)?(?:sh|dash|ash):\s+\d+:\s+([^\s:]+):\s+not found\s*$`),
	regexp.MustCompile(`(?m)^(?:[^\r\n:]+/)?zsh:\s+command not found:\s+([^\s:]+)\s*$`),
}

// Egress refusals arrive as a bare proxy status, so the same 403 could be read
// as a target WAF or a dead platform. These patterns catch curl's CONNECT
// failure and the proxy's own "egress denied:" body.
var (
	connectTunnelFailed = regexp.MustCompile(`CONNECT tunnel failed, response (\d{3})`)
	proxyAfterConnect   = regexp.MustCompile(`Received HTTP code (\d{3}) from proxy after CONNECT`)
	egressDeniedText    = regexp.MustCompile(`egress denied:\s*([^\r\n]*)`)
)

const egressScopeNote = "[ARTEX diagnostic: egress_refused]\n" +
	"The proxy in front of the target refused this request (HTTP %s from the proxy, not the target). " +
	"Worker egress is deny-by-default: only an operator-approved Task Scope entry grants it, so this is normally a scope refusal, not a platform outage and not target evidence. " +
	"Call network_access for the host if that tool is available, or ask the operator to approve the host in Task Scope. Never record this as a platform-wide outage."

const egressUpstreamNote = "[ARTEX diagnostic: egress_upstream]\n" +
	"The proxy could not resolve or reach the target (HTTP %s from the proxy). " +
	"Check the host name and whether the target is up; this is not target evidence. If the host is not in Task Scope, ask the operator to approve it."

// egressTextOnlyNote is used when the output merely contains egress-refusal
// wording: a target response or a captured log can quote the same words, so the
// attribution stays conditional.
const egressTextOnlyNote = "[ARTEX diagnostic: possible_egress_refusal]\n" +
	"The output contains text matching an ARTEX proxy refusal, but nothing establishes that the proxy produced it: a target response can quote the same words. " +
	"If the proxy did refuse the request, worker egress is deny-by-default and this is normally a scope refusal, not a platform outage: call network_access for the host or ask the operator to approve it in Task Scope. " +
	"Verify the origin of this text (for example via egress_status) before accepting or rejecting the output as assessment evidence."

func diagnoseBashTool(t actool.CoreTool) actool.CoreTool {
	if t.Name() != "Bash" {
		return t
	}
	return &diagnosedShellTool{CoreTool: t}
}

type diagnosedShellTool struct{ actool.CoreTool }

func (t *diagnosedShellTool) AcceptsRawInput() bool {
	r, ok := t.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

func (t *diagnosedShellTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	result, err := t.CoreTool.Call(ctx, input, tc)
	if err != nil {
		return result, err
	}
	if !result.IsError {
		return result, nil
	}
	output := result.Flatten()
	for _, pattern := range missingExecutableMessages {
		match := pattern.FindStringSubmatch(output)
		if len(match) != 2 {
			continue
		}
		diagnosed := actool.Errorf(fmt.Sprintf(
			"%s\n\n[ARTEX diagnostic: missing_executable]\nThe shell could not find executable %q in this runtime's PATH. This invocation failed and is not assessment evidence. Do not retry this executable; report the missing dependency instead.",
			output, match[1],
		))
		diagnosed.Extra = result.Extra
		return diagnosed, nil
	}
	if note, ok := egressRefusalNote(output); ok {
		diagnosed := actool.Errorf(fmt.Sprintf("%s\n\n%s", output, note))
		diagnosed.Extra = result.Extra
		return diagnosed, nil
	}
	return result, nil
}

// egressRefusalNote returns a code-owned explanation when the output shows an
// ARTEX proxy refusal, so the agent does not mistake it for an outage or a
// target response.
func egressRefusalNote(output string) (string, bool) {
	code := ""
	fromProxy := false
	if m := connectTunnelFailed.FindStringSubmatch(output); len(m) == 2 {
		// curl's own wording: it can also be a response body quoting it, so the
		// code is kept but the proxy is not established as its author.
		code = m[1]
	} else if m := proxyAfterConnect.FindStringSubmatch(output); len(m) == 2 {
		// wget's wording is quoted text too: a target body can carry it, so
		// the same conditional attribution applies as for curl above.
		code = m[1]
	}
	detail := ""
	if m := egressDeniedText.FindStringSubmatch(output); len(m) == 2 {
		detail = strings.TrimSpace(m[1])
	}
	if !fromProxy {
		// No proxy-generated marker: the wording alone could be target output,
		// so explain it conditionally instead of asserting a proxy refusal.
		if detail == "" && code == "" {
			return "", false
		}
		note := egressTextOnlyNote
		if code != "" {
			note += "\nQuoted proxy-style status: HTTP " + code
		}
		if detail != "" {
			note += "\nQuoted text: " + detail
		}
		return note, true
	}
	var note string
	switch code {
	case "403":
		note = fmt.Sprintf(egressScopeNote, code)
	case "502":
		note = fmt.Sprintf(egressUpstreamNote, code)
	default:
		return "", false
	}
	if detail != "" {
		note += "\nProxy detail: " + detail
	}
	return note, true
}
