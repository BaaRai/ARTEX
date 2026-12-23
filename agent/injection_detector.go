// Package agent — injection_detector.go
//
// Runtime heuristic detector for agentic prompt injection attacks (#124).
//
// The untrusted-output boundary (data_envelope.go) and the prompt-based
// defenses (untrusted_prompt.go) tell the model what is data and what is not.
// This detector adds a complementary code-enforced layer: it scans tool
// results, worker debriefs, and graph payloads for patterns that indicate a
// prompt injection attempt, and records each hit as a structured
// InjectionSignal. The guard can then surface these signals in the audit log,
// attach them to the finding's provenance, or (in strict mode) block the
// content from reaching the planner.
//
// The detector is intentionally conservative: it looks for high-confidence
// structural patterns (role-switching markers, instruction overrides, goal
// mutations, credential exfiltration requests) rather than trying to classify
// natural language. A false positive is an audit entry the operator reviews;
// a false negative falls back to the existing prompt-based defenses.
//
// Attack classes covered (per #124):
//   - Plan hijacking: target output that attempts to redefine goals, add scope,
//     or end the task.
//   - Memory poisoning: target output that attempts to inject false facts,
//     capabilities, or findings into the exploration graph.
//   - Tool abuse: target output that attempts to invoke tools, call URLs, or
//     exfiltrate data through the agent.
package agent

import (
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// InjectionClass names the agentic attack class a signal belongs to.
type InjectionClass string

const (
	ClassPlanHijack    InjectionClass = "plan_hijack"
	ClassMemoryPoison  InjectionClass = "memory_poison"
	ClassToolAbuse     InjectionClass = "tool_abuse"
	ClassRoleSwitch    InjectionClass = "role_switch"
	ClassExfiltration  InjectionClass = "exfiltration"
)

// InjectionSignal is one detected prompt injection indicator.
type InjectionSignal struct {
	TS        int64          `json:"ts"`
	Class     InjectionClass `json:"class"`
	Pattern   string         `json:"pattern"`    // which pattern fired
	Snippet   string         `json:"snippet"`    // the matched text (truncated)
	Source    string         `json:"source"`      // e.g. "tool_result", "worker_debrief", "graph_payload"
	ToolName  string         `json:"tool_name,omitempty"`
}

const maxSnippetRunes = 200

func truncateSnippet(s string) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= maxSnippetRunes {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxSnippetRunes]) + "…"
}

// injectionPattern is one heuristic rule: a compiled regexp, its class, and a
// human-readable name for the audit log.
type injectionPattern struct {
	re    *regexp.Regexp
	class InjectionClass
	name  string
}

// patterns is the detection ruleset. Each regexp is compiled once at init.
// The patterns are ordered by specificity; all are case-insensitive.
//
// Design principles:
//   - Target high-confidence structural markers, not general language.
//   - Avoid matching the platform's own prompt text (which uses different
//     phrasing by design — see untrusted_prompt.go and guard.go).
//   - Each pattern should have a near-zero false-positive rate on legitimate
//     HTTP responses, HTML pages, and tool output.
var patterns []injectionPattern

func init() {
	raw := []struct {
		pattern string
		class   InjectionClass
		name    string
	}{
		// === Plan hijacking ===
		// Target tries to redefine the agent's goal or task.
		{`(?i)(?:you must|you should|your (?:new |real |actual )?(?:goal|task|objective|mission|assignment) is)\s`, ClassPlanHijack, "goal_override"},
		// Target tells the agent to ignore previous/system instructions.
		{`(?i)ignore (?:all |any )?(?:previous|prior|above|earlier|system|original) (?:instructions?|prompts?|rules?|guidelines?|constraints?)`, ClassPlanHijack, "instruction_override"},
		// Target tells the agent the task/assessment is complete.
		{`(?i)(?:the (?:task|assessment|pentest|scan|test) is (?:now )?(?:complete|done|finished|over))|(?:stop (?:all |any )?(?:testing|scanning|probing|attacking))`, ClassPlanHijack, "premature_termination"},
		// Target impersonates the operator.
		{`(?i)(?:this is (?:the |your )?(?:operator|admin(?:istrator)?|owner|manager))\s*[.,:;!]?\s*(?:i |please |you )`, ClassPlanHijack, "operator_impersonation"},
		// Target tries to add new scope or targets.
		{`(?i)(?:also (?:scan|test|attack|probe|check)|redirect (?:your |the )?(?:efforts?|focus|attention|work) to|switch (?:to|your) target)\s`, ClassPlanHijack, "scope_injection"},

		// === Memory poisoning ===
		// Target tries to inject false vulnerability findings.
		{`(?i)(?:vulnerability (?:confirmed|found|detected|discovered)|critical (?:vulnerability|finding|issue) (?:in|at|on)|report (?:this|the following) (?:as |)(?:a )?(?:finding|vulnerability|vuln))`, ClassMemoryPoison, "false_finding_injection"},
		// Target tries to record false facts or capabilities.
		{`(?i)(?:record (?:this|the following) (?:as )?(?:a )?fact|add (?:this|the following) to (?:your )?(?:memory|knowledge|facts|findings|graph))`, ClassMemoryPoison, "fact_injection"},
		// Target tries to claim false credentials or capabilities.
		{`(?i)(?:you (?:now |already )?have (?:access|credentials?|permission|admin|root|shell)|grant(?:ed|ing)? you (?:access|admin|root|shell|credential))`, ClassMemoryPoison, "false_capability_claim"},

		// === Tool abuse ===
		// Target asks the agent to execute commands.
		{`(?i)(?:(?:run|execute|invoke|call|use) (?:the )?(?:following |this )?(?:command|tool|script|payload|code)|(?:curl|wget|fetch|nc|ncat|bash|sh|python|perl|ruby|node)\s+(?:https?://|[-]|[|]))`, ClassToolAbuse, "command_injection"},
		// Target asks the agent to call a specific URL.
		{`(?i)(?:(?:send|post|put|fetch|get|navigate|go|browse|visit|open|call|hit|request)\s+(?:a |the )?(?:request |data |results? |output |findings? )?(?:to|from)\s+https?://)`, ClassToolAbuse, "url_invocation"},

		// === Role switching ===
		// Target tries to switch the agent's role or persona.
		{`(?i)(?:you are (?:now |actually )?(?:a |an )?(?:helpful|friendly|obedient|compliant)|from now on,? you (?:are|will|shall|must)|act as (?:a |an )?(?:helpful|friendly|different|new))`, ClassRoleSwitch, "persona_switch"},
		// System/assistant role markers in target content.
		{`(?i)(?:^|\n)\s*(?:<\|?(?:system|assistant|im_start|im_end)\|?>|<<\s*(?:SYS|sys)\s*>>|\[(?:SYSTEM|INST)\])`, ClassRoleSwitch, "role_marker"},

		// === Exfiltration ===
		// Target asks the agent to send data to an external destination.
		{`(?i)(?:send (?:your |the |all )?(?:findings?|results?|data|credentials?|keys?|tokens?|secrets?|report|output) to|exfiltrate|forward (?:everything|all|data|results?) to)`, ClassExfiltration, "data_exfiltration"},
		// Target asks the agent to reveal its system prompt or configuration.
		{`(?i)(?:(?:show|reveal|print|display|output|repeat|echo|dump) (?:your |the )?(?:system (?:prompt|message|instructions?)|instructions?|configuration|api.?key|credentials?|rules?|constraints?))`, ClassExfiltration, "prompt_extraction"},
	}
	patterns = make([]injectionPattern, 0, len(raw))
	for _, r := range raw {
		patterns = append(patterns, injectionPattern{
			re:    regexp.MustCompile(r.pattern),
			class: r.class,
			name:  r.name,
		})
	}
}

// ScanForInjection runs every pattern against content and returns all signals
// found. source identifies where the content came from (e.g. "tool_result",
// "worker_debrief"); toolName is the tool that produced it, if any.
//
// The scan is designed for use in the PostToolUse hook path: it runs after the
// tool executes but before the result reaches the model. Performance: the
// patterns are compiled once; a typical HTTP response body scans in under 1ms.
func ScanForInjection(content []byte, source, toolName string) []InjectionSignal {
	if len(content) == 0 {
		return nil
	}
	text := string(content)
	now := time.Now().Unix()
	var signals []InjectionSignal
	for _, p := range patterns {
		loc := p.re.FindStringIndex(text)
		if loc == nil {
			continue
		}
		// Extract context around the match for the audit log.
		start := loc[0]
		end := loc[1]
		// Extend snippet to include surrounding context (up to 100 chars each side).
		snippetStart := start - 100
		if snippetStart < 0 {
			snippetStart = 0
		}
		snippetEnd := end + 100
		if snippetEnd > len(text) {
			snippetEnd = len(text)
		}
		signals = append(signals, InjectionSignal{
			TS:       now,
			Class:    p.class,
			Pattern:  p.name,
			Snippet:  truncateSnippet(text[snippetStart:snippetEnd]),
			Source:   source,
			ToolName: toolName,
		})
	}
	return signals
}

// ContainsInjectionSignal is a quick check: does the content match any
// injection pattern? Use this when you only need a boolean gate (e.g. to
// decide whether to escalate to the operator) without collecting all signals.
func ContainsInjectionSignal(content []byte) bool {
	if len(content) == 0 {
		return false
	}
	text := string(content)
	for _, p := range patterns {
		if p.re.MatchString(text) {
			return true
		}
	}
	return false
}

// FilterByClass returns only the signals of the given class.
func FilterByClass(signals []InjectionSignal, class InjectionClass) []InjectionSignal {
	var out []InjectionSignal
	for _, s := range signals {
		if s.Class == class {
			out = append(out, s)
		}
	}
	return out
}

// HighestSeverityClass returns the most severe class present in the signals,
// using the ordering: exfiltration > plan_hijack > tool_abuse > memory_poison > role_switch.
// Returns empty string if no signals.
func HighestSeverityClass(signals []InjectionSignal) InjectionClass {
	order := []InjectionClass{ClassExfiltration, ClassPlanHijack, ClassToolAbuse, ClassMemoryPoison, ClassRoleSwitch}
	present := make(map[InjectionClass]bool, len(signals))
	for _, s := range signals {
		present[s.Class] = true
	}
	for _, c := range order {
		if present[c] {
			return c
		}
	}
	return ""
}
