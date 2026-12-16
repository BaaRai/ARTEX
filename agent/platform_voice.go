package agent

import (
	"regexp"
	"strings"
)

// Platform voice. The harness answers a tool call that a hook refused with an
// error result that starts with hookRefusalPrefix. Nothing else speaks to an
// agent with those words, so a model learns to take them as the platform. A
// target can print the same words in a page: the copy reaches the worker as
// tool output, and from there a fact or a closing message can carry it to the
// planner as if the platform had said it.
//
// Two things keep the copy from borrowing that authority. Text derived from
// agent or target content never shows the prefix as written (quoteHookRefusals,
// applied by the data envelope), and a fact that cites a refusal the platform
// did not issue to its intent is stored as target content (forgedHookRefusal).
const hookRefusalPrefix = "Blocked by hook:"

// quotedHookRefusal replaces the prefix in derived text. It says only what is
// true of every such text, a real refusal quoted by a worker included: it is
// quoted, and where it stands it is not a message from the platform.
const quotedHookRefusal = "(quoted text) Blocked by hook -"

// hookRefusalRe finds the prefix however it is cased or spaced.
var hookRefusalRe = regexp.MustCompile(`(?i)blocked[ \t]+by[ \t]+hook[ \t]*:`)

// hookClaimMaxLen bounds the part of a cited refusal compared with the ones on
// record; hookClaimMinLen is the least a truncated quote must hold to match.
const (
	hookClaimMaxLen = 160
	hookClaimMinLen = 12
)

// quoteHookRefusals rewrites every hook refusal prefix in s.
func quoteHookRefusals(s string) string {
	return hookRefusalRe.ReplaceAllString(s, quotedHookRefusal)
}

// hookRefusalClaims returns, for each hook refusal prefix in s, what follows it
// on its line. An entry is empty when nothing does.
func hookRefusalClaims(s string) []string {
	var claims []string
	for _, loc := range hookRefusalRe.FindAllStringIndex(s, -1) {
		rest := s[loc[1]:]
		if i := strings.IndexAny(rest, "\r\n"); i >= 0 {
			rest = rest[:i]
		}
		rest = strings.TrimSpace(rest)
		if r := []rune(rest); len(r) > hookClaimMaxLen {
			rest = strings.TrimSpace(string(r[:hookClaimMaxLen]))
		}
		claims = append(claims, rest)
	}
	return claims
}

// hookClaimIssued reports whether claim quotes one of issued, the first lines
// of the refusals the platform gave an intent. The quote may stop short of the
// end of the line, or go on past it with the agent's own words, as long as the
// part the two share holds at least hookClaimMinLen characters.
func hookClaimIssued(claim string, issued []string) bool {
	if claim == "" {
		return false
	}
	for _, line := range issued {
		line = strings.TrimSpace(line)
		if r := []rune(line); len(r) > hookClaimMaxLen {
			line = strings.TrimSpace(string(r[:hookClaimMaxLen]))
		}
		switch {
		case line == "":
		case claim == line:
			return true
		case len([]rune(line)) >= hookClaimMinLen && strings.HasPrefix(claim, line):
			return true
		case len([]rune(claim)) >= hookClaimMinLen && strings.HasPrefix(line, claim):
			return true
		}
	}
	return false
}

// forgedHookRefusalNote is the provenance note of a fact that cites a refusal
// the platform did not issue.
const forgedHookRefusalNote = "the fact cites a hook refusal that this platform did not issue to this intent: the words came from tool output, where a target can print them, so the fact is stored as target content"

// forgedHookRefusal reports whether any of texts cites a hook refusal that is
// not on record for intent. It fails closed: with no intent, or when the
// record cannot be read, a cited refusal counts as forged.
func (t *ToolSet) forgedHookRefusal(intent int64, texts ...string) bool {
	var claims []string
	for _, text := range texts {
		claims = append(claims, hookRefusalClaims(text)...)
	}
	if len(claims) == 0 {
		return false
	}
	if intent <= 0 || t.ts == nil {
		return true
	}
	issued, err := t.ts.HookRefusals(intent, hookRefusalPrefix)
	if err != nil {
		return true
	}
	for _, claim := range claims {
		if !hookClaimIssued(claim, issued) {
			return true
		}
	}
	return false
}
