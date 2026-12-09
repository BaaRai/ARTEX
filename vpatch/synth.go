package vpatch

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/Autumn-27/norma/llm"
)

// SynthesisInput carries the finding, bound exploit traffic, and feedback from
// any prior shadow false positives or bypass rounds.
type SynthesisInput struct {
	FindingID      int64        `json:"finding_id"`
	Title          string       `json:"title"`
	VulnClass      string       `json:"vuln_class"`
	Severity       string       `json:"severity"`
	Summary        string       `json:"summary"`
	Round          int          `json:"round"`
	Proofs         []Exchange   `json:"proofs"`
	PriorRules     string       `json:"prior_rules,omitempty"`
	FalsePositives []EvalResult `json:"false_positives,omitempty"`
	Bypasses       []Exchange   `json:"bypasses,omitempty"`
}

// Synthesizer produces candidate ModSecurity SecRule directives from a finding
// and prior iteration feedback.
type Synthesizer interface {
	Synthesize(ctx context.Context, in SynthesisInput) (string, error)
}

const synthesizerSystemPrompt = `You are a defensive WAF engineer writing minimal, surgical ModSecurity SecLang (Coraza v3 compatible) virtual-patch rules.

Output rules:
1. Output ONLY valid SecRule directives (no prose before or after, or inside a single fenced code block).
2. Assign unique numeric rule IDs in the 900100-900999 range.
3. Scope each rule tightly to the vulnerable route/parameter/header pattern so legitimate application traffic is never blocked.
4. Use phase:1 or phase:2 with "deny,status:403,log,msg:'...'".
5. Never use Include, SecAuditLog, SecDebugLog, exec:, @inspectFile, @pmFromFile, or wildcard rules that deny all traffic to an endpoint without matching the exploit pattern.
6. When false positives are provided, refine the rule to allow every benign sample while still blocking the exploit proofs and any bypasses.`

// LLMSynthesizer generates SecRules using a Norma llm.Provider and validates
// compile-time safety with Coraza before returning.
type LLMSynthesizer struct {
	Provider  llm.Provider
	MaxTokens int
}

var fencedBlockRE = regexp.MustCompile("(?s)```[a-zA-Z0-9_-]*\\s*\\n(.*?)\\n```")

// ExtractSecRules strips optional markdown fences from a model reply.
func ExtractSecRules(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if m := fencedBlockRE.FindStringSubmatch(trimmed); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return trimmed
}

func formatExchangeForPrompt(ex Exchange) string {
	var b strings.Builder
	fmt.Fprintf(&b, "- [%s] %s %s", ex.ID, ex.Method, ex.URL)
	if len(ex.Body) > 0 {
		body := string(ex.Body)
		if len(body) > 512 {
			body = body[:512] + "...(truncated)"
		}
		fmt.Fprintf(&b, "\n  body: %s", body)
	}
	return b.String()
}

func buildSynthesisPrompt(in SynthesisInput) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Finding #%d: %s (class=%s, severity=%s, round=%d)\nSummary: %s\n",
		in.FindingID, in.Title, in.VulnClass, in.Severity, in.Round, in.Summary)
	b.WriteString("\nExploit proof requests that MUST be blocked:\n")
	for _, p := range in.Proofs {
		b.WriteString(formatExchangeForPrompt(p) + "\n")
	}
	if strings.TrimSpace(in.PriorRules) != "" {
		b.WriteString("\nPrior candidate rules:\n" + in.PriorRules + "\n")
	}
	if len(in.FalsePositives) > 0 {
		b.WriteString("\nLegitimate requests falsely blocked by prior rules (MUST be allowed):\n")
		for _, fp := range in.FalsePositives {
			fmt.Fprintf(&b, "- [%s] %s %s (matched rules: %+v)\n", fp.ExchangeID, fp.Method, fp.URL, fp.MatchedRules)
		}
	}
	if len(in.Bypasses) > 0 {
		b.WriteString("\nBypass requests that evaded prior rules (MUST now be blocked):\n")
		for _, bp := range in.Bypasses {
			b.WriteString(formatExchangeForPrompt(bp) + "\n")
		}
	}
	b.WriteString("\nEmit the updated minimal SecRule directives.")
	return b.String()
}

func (s *LLMSynthesizer) Synthesize(ctx context.Context, in SynthesisInput) (string, error) {
	if s == nil || s.Provider == nil {
		return "", fmt.Errorf("virtual patch synthesizer has no LLM provider")
	}
	maxTok := s.MaxTokens
	if maxTok <= 0 {
		maxTok = 2048
	}
	req := llm.CompletionRequest{
		System:    []string{synthesizerSystemPrompt},
		Messages:  []llm.Message{llm.UserText(buildSynthesisPrompt(in))},
		MaxTokens: maxTok,
	}
	msg, stop, _, err := s.Provider.Complete(ctx, req)
	if err != nil {
		return "", err
	}
	if stop == "max_tokens" || stop == "length" {
		return "", fmt.Errorf("synthesized SecRules truncated (%s)", stop)
	}
	rules := ExtractSecRules(msg.Text())
	clean, err := SanitizeAndCheckRules(rules)
	if err != nil {
		return "", err
	}
	if _, err := CompileRules(clean, false); err != nil {
		return "", err
	}
	return clean, nil
}
