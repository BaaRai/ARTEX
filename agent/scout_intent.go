package agent

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

var (
	// scoutStartRe matches a direction that starts with reconnaissance.
	scoutStartRe = regexp.MustCompile(`^\W*(?:(?:perform|run|do|conduct|start|continue|complete|finish|a|an|the|and|with|initial|quick|light|broad|wide|full|further|active|passive|passively|unauthenticated|external|surface|basic|general) )*` +
		`(?:recon(?:naissance)?\b|enumerat|fingerprint|crawl|spider|inventory\b|map(?:ping)?\b|survey\b|discover|` +
		`(?:port|service|host|network|subdomain|dns|content|directory|route|endpoint|technology|asset)[ -](?:scan|sweep|discovery|enumeration|mapping|inventory|fingerprint)|` +
		`(?:scan|identify|list|collect|catalog|catalogue|gather) (?:[\w./:-]+ ){0,6}(?:ports|services|hosts|subdomains|technologies|versions|endpoints|routes|directories|pages|assets|javascript|entry points|attack surface)\b)`)

	// scoutOtherRe matches a word of any other work. One is enough: the direction is then
	// more than reconnaissance, or it is not clear that it is not.
	scoutOtherRe = regexp.MustCompile(`\b(?:exploit|payload|inject|bypass|circumvent|evad|verif|confirm|prov(?:e|ing)\b|proof|validat|reproduc|retest|poc\b|pwn|attack|abus|test|try\b|attempt|check|vulnerab|weak|flaw|bug|cve\b|hypothes|finding|capabilit|` +
		`chain|escalat|privileg|pivot|lateral|tunnel|flags?\b|goal|takeover|take over|hijack|forg|craft|tamper|manipulat|modif|chang|spoof|smuggl|desync|rac(?:e|ing)\b|fuzz|brute|spray|crack|shell|execut|command|root\b|admin|` +
		`log ?in|logon|sign ?in|auth|session|cookie|jwt|token|oauth|credential|password|passwd|secret|keys?\b|api ?key|users?\b|username|accounts?\b|e?mails?\b|identit|tenant|objects?\b|ids?\b|roles?\b|permission|access control|` +
		`upload|overwrit|writ(?:e|ing)\b|creat|delet|registr|register|submit|extract|dump|leak|exfil|steal|sensitive|disclos|decrypt|decompil|revers|binar|then use|use it|use them)`)

	// scoutHostRe matches the host of a target, whose name says nothing about the work.
	scoutHostRe = regexp.MustCompile(`(?:https?://)?[\w-]+(?:\.[\w-]+)+(?::\d+)?`)

	// scoutPayloadKeys are the fields of an intent that belong to a chain, a hypothesis or
	// a mutation.
	scoutPayloadKeys = []string{"gains", "consumes", "hypothesis_id", "wait_for_lease", "capability_shadow_warning", "gate_constant_shadow_warning"}
)

// ScoutIntent reports whether an intent of the planner is plain reconnaissance, so that a
// small model can do it. Whatever is not clear is no reconnaissance: exploitation, a step
// of a chain, a verification, a tournament branch, a direction of the operator.
func ScoutIntent(intent *db.Node) bool {
	if intent == nil || intent.Origin != "planner" {
		return false
	}
	var p map[string]any
	if json.Unmarshal(intent.Payload, &p) != nil {
		return false
	}
	for _, key := range scoutPayloadKeys {
		if _, ok := p[key]; ok {
			return false
		}
	}
	summary, _ := p["summary"].(string)
	if family := extractIntentVector(p, summary); family != "" && family != "recon" {
		return false
	}
	text := strings.Join(strings.Fields(strings.ToLower(summary)), " ")
	if !scoutStartRe.MatchString(text) {
		return false
	}
	return !scoutOtherRe.MatchString(scoutHostRe.ReplaceAllString(strings.ReplaceAll(text, "attack surface", ""), " "))
}
