package bounty

import (
	"regexp"
	"strings"
)

var (
	automationDeniedPolicy      = regexp.MustCompile(`(?:automated[^.]{0,120}(?:prohibit|forbid|disallow|not allowed|not permitted)|(?:prohibit|forbid|disallow|not allowed|not permitted)[^.]{0,120}automated|manual testing only|manual testing must be used)`)
	automationAllowedPolicy     = regexp.MustCompile(`(?:automated (?:security )?(?:scanning|scans|scanners|testing|tools) (?:is |are )?(?:allowed|permitted)|automation (?:is )?(?:allowed|permitted))`)
	automationConditionalPolicy = regexp.MustCompile(`\b(?:only|except|unless|approval|approved|permission|contact|staging|production|restricted|conditional|condition|must first|prior to)\b`)
)

// AutomationAllowed returns true only when the policy contains a direct,
// affirmative statement that automated security testing is allowed. It is a
// deliberately conservative lexical gate: policy text is provider-supplied,
// untrusted, and never sent to an LLM to authorize activity.
func AutomationAllowed(policy string) (bool, string) {
	text := strings.ToLower(strings.Join(strings.Fields(policy), " "))
	if text == "" {
		return false, "program policy is missing; manual review required"
	}
	text = strings.ReplaceAll(text, "!", ".")
	if automationDeniedPolicy.MatchString(text) || strings.Contains(text, "no automated") || strings.Contains(text, "do not use automated") || strings.Contains(text, "do not run automated") {
		return false, "program policy prohibits or restricts automated testing"
	}
	if automationConditionalPolicy.MatchString(text) {
		return false, "policy contains conditions or restrictions the automation cannot verify; manual review required"
	}
	if automationAllowedPolicy.MatchString(text) {
		return true, "policy explicitly allows automated security testing"
	}
	return false, "policy does not clearly permit automated testing; manual review required"
}
