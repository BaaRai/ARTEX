package agent

import (
	"fmt"
	"strings"
)

// PassiveSignalSummary is one compact, zero-LLM vulnerability lead derived
// deterministically from recorded traffic for a declared scope host.
type PassiveSignalSummary struct {
	Host     string
	Severity string // high | medium | low | info
	Kind     string
	Method   string
	Template string
	Param    string
	Context  string
	Detail   string
	Count    int
	SampleID string
}

// SetPassiveSignals wires the source of deterministic passive traffic signals
// shown to the planner each round. nil (the default) shows nothing.
func (p *Planner) SetPassiveSignals(fn func(taskID int64) []PassiveSignalSummary) {
	p.passiveSignals = fn
}

// passiveSignalsField is the untrusted envelope field for passive traffic leads:
// route templates, parameter names, and error excerpts come from target traffic.
const passiveSignalsField = "passive_traffic_signals"

const plannerMaxPassiveSignals = 10

func (p *Planner) passiveSignalsBlock(taskID int64, env dataEnvelope) string {
	if p == nil || p.passiveSignals == nil || taskID <= 0 {
		return ""
	}
	return renderPassiveSignals(p.passiveSignals(taskID), env)
}

func cleanPassiveLine(s string, maxLen int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	if maxLen > 0 && len(s) > maxLen {
		s = s[:maxLen]
	}
	return s
}

// renderPassiveSignals formats high- and medium-severity passive traffic leads
// inside the untrusted data envelope so the planner can dispatch targeted
// verification intents without burning turns scanning raw traffic.
func renderPassiveSignals(signals []PassiveSignalSummary, env dataEnvelope) string {
	if len(signals) == 0 {
		return ""
	}
	var lines []string
	omitted := 0
	for _, s := range signals {
		sev := strings.ToLower(strings.TrimSpace(s.Severity))
		if sev != "high" && sev != "medium" {
			continue
		}
		if len(lines) >= plannerMaxPassiveSignals {
			omitted++
			continue
		}
		host := cleanPassiveLine(s.Host, 128)
		method := cleanPassiveLine(s.Method, 16)
		tmpl := cleanPassiveLine(s.Template, 128)
		kind := cleanPassiveLine(s.Kind, 48)
		param := cleanPassiveLine(s.Param, 64)
		ctx := cleanPassiveLine(s.Context, 48)
		detail := cleanPassiveLine(s.Detail, 160)
		sample := cleanPassiveLine(s.SampleID, 64)

		var parts []string
		parts = append(parts, fmt.Sprintf("[%s] %s", sev, kind))
		if host != "" || tmpl != "" {
			parts = append(parts, strings.TrimSpace(method+" "+host+tmpl))
		}
		if param != "" {
			parts = append(parts, "param="+param)
		}
		if ctx != "" {
			parts = append(parts, "ctx="+ctx)
		}
		if detail != "" {
			parts = append(parts, detail)
		}
		if s.Count > 1 {
			parts = append(parts, fmt.Sprintf("x%d", s.Count))
		}
		if sample != "" {
			parts = append(parts, "exchange="+sample)
		}
		lines = append(lines, "- "+strings.Join(parts, " | "))
	}
	if len(lines) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Passive traffic signals on declared scope hosts (zero-token leads from recorded traffic; verify before reporting, inspect via traffic_get or traffic_signals)]:\n")
	b.WriteString(env.wrap(passiveSignalsField, strings.Join(lines, "\n")))
	if omitted > 0 {
		fmt.Fprintf(&b, "\n(%d more high/medium passive signal(s) omitted; call traffic_signals on a host for the full list.)", omitted)
	}
	return b.String()
}
