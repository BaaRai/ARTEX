package db

import (
	"fmt"
	"net/netip"
	"strings"
)

// Program scope import (#519): the operator pastes a bug bounty program's scope
// page, ARTEX shows what each line becomes, and the task is created from it.
//
// The two lists are not symmetric, and each side maps to what the platform can
// actually enforce:
//
//   - An in-scope line becomes task scope. A registrable domain, or a wildcard
//     over one, is a root_domain row, which already covers that domain and its
//     subdomains. A single host that is not a registrable domain, such as
//     api.example.com, is a subdomain row, so a program that lists only that
//     host never widens the task to the whole domain. Addresses, ranges, ICP
//     filings and keywords keep their existing scope kinds.
//   - An out-of-scope line becomes a task block rule. A domain, or a wildcard
//     over one, is a domain_suffix rule: it matches the domain itself and its
//     subdomains on a label boundary, which is what "out of scope" means on a
//     program page. A single host is an exact_domain rule, an address is
//     exact_ip, a range is cidr, and a URL that carries a path is exact_url.
//
// Nothing is dropped. A line that cannot be read becomes an issue that names
// the line, and the caller refuses to create the task while issues remain.

const (
	// MaxProgramScopeLines caps one import. A scope page pasted by hand stays
	// far below it; the cap keeps a mistaken paste of a whole page from turning
	// into thousands of scope rows and block rules in one request.
	MaxProgramScopeLines = 500
	// MaxProgramScopeLineLength is the longest single line that is read. A
	// longer line is reported as an issue instead of being cut into a rule.
	MaxProgramScopeLineLength = 1024
	// MaxProgramScopeTextBytes caps each pasted box.
	MaxProgramScopeTextBytes = 64 << 10
)

// Directions of a program scope entry.
const (
	ProgramDirectionIn  = "in"
	ProgramDirectionOut = "out"
)

// ProgramScopeEntry is one parsed line: the task scope row it becomes when the
// line is in scope, or the block rule it becomes when it is out of scope.
type ProgramScopeEntry struct {
	Direction string `json:"direction"` // in | out
	Line      int    `json:"line"`      // 1-based line number within its own box
	Raw       string `json:"raw"`       // the line as pasted, bullet removed
	// Kind is the task_scope kind for an in-scope entry (root_domain, subdomain,
	// ip, cidr, icp, keyword) and the block-rule kind for an out-of-scope one
	// (domain_suffix, exact_domain, exact_ip, cidr, exact_url).
	Kind  string `json:"kind"`
	Value string `json:"value"`          // normalized value handed to the scope row or the rule pattern
	Note  string `json:"note,omitempty"` // short explanation shown in the preview
}

// ProgramScopeIssue is a line that could not be read. It is never dropped: the
// preview shows it and task creation refuses while one remains.
type ProgramScopeIssue struct {
	Section string `json:"section"` // in | out: the line numbers are per section
	Line    int    `json:"line"`
	Raw     string `json:"raw"`
	Error   string `json:"error"`
}

// ProgramScopeWarning is a line that reads but is worth flagging: a duplicate,
// the same entry in both lists, or a block rule that excludes something the
// other list puts in scope.
type ProgramScopeWarning struct {
	Section string `json:"section"`
	Line    int    `json:"line"`
	Raw     string `json:"raw"`
	Message string `json:"message"`
}

// ProgramScopeSectionLabel is how a section is named in a message. Line numbers
// restart in each box, so a message without the section reads as a duplicate of
// another line when it is not.
func ProgramScopeSectionLabel(section string) string {
	if section == ProgramDirectionOut {
		return "Out of scope"
	}
	return "In scope"
}

// Text is the sentence shown to the operator, and the sentence the API returns
// when it refuses a task, so both read the same.
func (i ProgramScopeIssue) Text() string {
	if i.Line <= 0 {
		return i.Error
	}
	return fmt.Sprintf("%s line %d: %s", ProgramScopeSectionLabel(i.Section), i.Line, i.Error)
}

// Text is the sentence shown for a warning.
func (w ProgramScopeWarning) Text() string {
	if w.Line <= 0 {
		return w.Message
	}
	return fmt.Sprintf("%s line %d: %s", ProgramScopeSectionLabel(w.Section), w.Line, w.Message)
}

// ParsedProgramScope is the preview of one pasted program scope.
type ParsedProgramScope struct {
	Entries  []ProgramScopeEntry   `json:"entries"`
	Issues   []ProgramScopeIssue   `json:"issues"`
	Warnings []ProgramScopeWarning `json:"warnings"`
}

// InScope returns the entries that become task scope rows.
func (p ParsedProgramScope) InScope() []ProgramScopeEntry {
	return p.entriesIn(ProgramDirectionIn)
}

// OutOfScope returns the entries that become task block rules.
func (p ParsedProgramScope) OutOfScope() []ProgramScopeEntry {
	return p.entriesIn(ProgramDirectionOut)
}

func (p ParsedProgramScope) entriesIn(direction string) []ProgramScopeEntry {
	out := make([]ProgramScopeEntry, 0, len(p.Entries))
	for _, e := range p.Entries {
		if e.Direction == direction {
			out = append(out, e)
		}
	}
	return out
}

// Empty reports whether the pasted text produced no entries at all.
func (p ParsedProgramScope) Empty() bool {
	return len(p.Entries) == 0
}

// SplitProgramScopeText splits one pasted box on its "In scope" and "Out of
// scope" headings. found is false when the text carries neither heading, which
// the caller reports instead of guessing which side a line belongs to: reading
// an excluded host as in scope is the mistake this feature exists to prevent.
func SplitProgramScopeText(text string) (inScope, outScope string, found bool) {
	inScope, outScope, _, found = splitProgramScopeText(text)
	return inScope, outScope, found
}

// splitProgramScopeText also returns the lines that sit above the first heading,
// as issues. Such a line belongs to neither list, and dropping it silently would
// scope a task by less than the operator pasted.
func splitProgramScopeText(text string) (inScope, outScope string, unassigned []ProgramScopeIssue, found bool) {
	var in, out []string
	current := ""
	for i, line := range strings.Split(text, "\n") {
		if direction, ok := programScopeHeading(line); ok {
			current = direction
			found = true
			continue
		}
		if current == "" {
			if cleaned := CleanProgramScopeLine(line); cleaned != "" {
				unassigned = append(unassigned, ProgramScopeIssue{
					Line:  i + 1,
					Raw:   cleaned,
					Error: "line is above the first heading, so it belongs to neither list: move it under \"In scope\" or \"Out of scope\"",
				})
			}
			continue
		}
		switch current {
		case ProgramDirectionIn:
			in = append(in, line)
		case ProgramDirectionOut:
			out = append(out, line)
		}
	}
	return strings.Join(in, "\n"), strings.Join(out, "\n"), unassigned, found
}

// ParseProgramScopeText parses one pasted box that carries its own headings.
func ParseProgramScopeText(text string) (ParsedProgramScope, error) {
	inScope, outScope, unassigned, found := splitProgramScopeText(text)
	if !found {
		return ParsedProgramScope{}, fmt.Errorf("no \"In scope\" or \"Out of scope\" heading found: add the headings, or paste the two lists into separate boxes")
	}
	parsed := ParseProgramScope(inScope, outScope)
	if len(unassigned) > 0 {
		parsed.Issues = append(unassigned, parsed.Issues...)
	}
	return parsed, nil
}

// ParseProgramScope parses the two lists. Line numbers are 1-based within the
// box the line came from, so the preview can point at the line the operator
// pasted without knowing which mode the form is in.
func ParseProgramScope(inScope, outScope string) ParsedProgramScope {
	parsed := ParsedProgramScope{
		Entries:  []ProgramScopeEntry{},
		Issues:   []ProgramScopeIssue{},
		Warnings: []ProgramScopeWarning{},
	}
	seen := map[string]int{}
	inSeen := map[string]ProgramScopeEntry{}
	outSeen := map[string]ProgramScopeEntry{}

	lines := 0
	collect := func(text, direction string) {
		if len(text) > MaxProgramScopeTextBytes {
			parsed.Issues = append(parsed.Issues, ProgramScopeIssue{
				Line:  0,
				Error: fmt.Sprintf("the %s list is larger than %d bytes", direction, MaxProgramScopeTextBytes),
			})
			return
		}
		for i, raw := range strings.Split(text, "\n") {
			lineNo := i + 1
			// A pasted box may carry its own headings; the caller has already
			// split on them, and a heading is never an entry.
			if _, ok := programScopeHeading(raw); ok {
				continue
			}
			cleaned := CleanProgramScopeLine(raw)
			if cleaned == "" {
				continue
			}
			if len(cleaned) > MaxProgramScopeLineLength {
				parsed.Issues = append(parsed.Issues, ProgramScopeIssue{
					Section: direction,
					Line:    lineNo,
					Raw:     cleaned[:64] + "...",
					Error:   fmt.Sprintf("line is longer than %d bytes", MaxProgramScopeLineLength),
				})
				continue
			}
			lines++
			if lines > MaxProgramScopeLines {
				parsed.Issues = append(parsed.Issues, ProgramScopeIssue{
					Section: direction,
					Line:    lineNo,
					Raw:     cleaned,
					Error:   fmt.Sprintf("more than %d lines in one import", MaxProgramScopeLines),
				})
				return
			}
			var (
				entry ProgramScopeEntry
				err   error
			)
			if direction == ProgramDirectionIn {
				entry, err = parseProgramInScopeLine(cleaned)
			} else {
				entry, err = parseProgramOutOfScopeLine(cleaned)
			}
			if err != nil {
				parsed.Issues = append(parsed.Issues, ProgramScopeIssue{Section: direction, Line: lineNo, Raw: cleaned, Error: err.Error()})
				continue
			}
			entry.Direction = direction
			entry.Line = lineNo
			entry.Raw = cleaned

			key := direction + "|" + entry.Kind + "|" + entry.Value
			if first, ok := seen[key]; ok {
				parsed.Warnings = append(parsed.Warnings, ProgramScopeWarning{
					Section: direction,
					Line:    lineNo,
					Raw:     cleaned,
					Message: fmt.Sprintf("duplicate of line %d", first),
				})
				continue
			}
			seen[key] = lineNo
			if direction == ProgramDirectionIn {
				inSeen[key] = entry
			} else {
				outSeen[key] = entry
			}
			parsed.Entries = append(parsed.Entries, entry)
		}
	}
	collect(inScope, ProgramDirectionIn)
	collect(outScope, ProgramDirectionOut)

	parsed.Warnings = append(parsed.Warnings, programScopeConflicts(parsed.InScope(), parsed.OutOfScope())...)
	return parsed
}

// programScopeConflicts reports the two ways a program scope contradicts
// itself: the same target in both lists, and a block rule that excludes a host
// the other list puts in scope. Neither is refused, because programs really do
// write both, and the operator has to see it before the task runs.
func programScopeConflicts(inScope, outScope []ProgramScopeEntry) []ProgramScopeWarning {
	var warnings []ProgramScopeWarning
	for _, out := range outScope {
		for _, in := range inScope {
			if message := programScopeConflict(in, out); message != "" {
				warnings = append(warnings, ProgramScopeWarning{Section: ProgramDirectionOut, Line: out.Line, Raw: out.Raw, Message: message})
			}
		}
	}
	// A subdomain that a root domain already covers is not a mistake, but it is
	// noise in the preview: say which line makes it redundant.
	for _, in := range inScope {
		if in.Kind != "subdomain" {
			continue
		}
		for _, other := range inScope {
			if other.Kind != "root_domain" || other.Line == in.Line {
				continue
			}
			if in.Value == other.Value || strings.HasSuffix(in.Value, "."+other.Value) {
				warnings = append(warnings, ProgramScopeWarning{
					Section: ProgramDirectionIn,
					Line:    in.Line,
					Raw:     in.Raw,
					Message: fmt.Sprintf("already inside the root domain on line %d", other.Line),
				})
				break
			}
		}
	}
	return warnings
}

func programScopeConflict(inScope, outScope ProgramScopeEntry) string {
	switch outScope.Kind {
	case "domain_suffix", "exact_domain":
		if inScope.Kind != "root_domain" && inScope.Kind != "subdomain" {
			return ""
		}
		covered := inScope.Value == outScope.Value
		if !covered && outScope.Kind == "domain_suffix" {
			covered = strings.HasSuffix(inScope.Value, "."+outScope.Value)
		}
		if covered {
			return fmt.Sprintf("line %d puts %s in scope and line %d blocks it", inScope.Line, inScope.Value, outScope.Line)
		}
	case "cidr", "exact_ip":
		if inScope.Kind != "ip" && inScope.Kind != "cidr" {
			return ""
		}
		blocked, ok := parseProgramPrefix(outScope.Value)
		if !ok {
			return ""
		}
		inScopeNet, ok := parseProgramPrefix(inScope.Value)
		if !ok {
			return ""
		}
		if blocked.Contains(inScopeNet.Addr()) {
			return fmt.Sprintf("line %d puts %s in scope and line %d blocks it", inScope.Line, inScope.Value, outScope.Line)
		}
	}
	return ""
}

func parseProgramPrefix(value string) (netip.Prefix, bool) {
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return prefix.Masked(), true
	}
	if addr, err := netip.ParseAddr(value); err == nil {
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	return netip.Prefix{}, false
}

// CleanProgramScopeLine removes the list decoration a scope page carries: the
// bullet or number in front of an entry and a trailing comma or semicolon.
func CleanProgramScopeLine(line string) string {
	s := strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
	for {
		trimmed := s
		for _, bullet := range []string{"-", "•", "+", "–", "—", "·", ">", "–"} {
			if rest, ok := strings.CutPrefix(trimmed, bullet); ok {
				trimmed = strings.TrimSpace(rest)
			}
		}
		// A leading "*" is a bullet only when it is not the wildcard label of
		// "*.example.com": dropping that one would turn an in-scope wildcard
		// into a different rule.
		if rest, ok := strings.CutPrefix(trimmed, "*"); ok && !strings.HasPrefix(rest, ".") {
			trimmed = strings.TrimSpace(rest)
		}
		if rest, ok := cutProgramScopeNumber(trimmed); ok {
			trimmed = rest
		}
		if trimmed == s {
			break
		}
		s = trimmed
	}
	return strings.TrimRight(s, " \t,;")
}

// cutProgramScopeNumber drops a leading "1." / "1)" / "1:" list marker. It
// requires whitespace after the marker so an address such as 1.2.3.4 keeps its
// first octet.
func cutProgramScopeNumber(s string) (string, bool) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 || i > 3 || i >= len(s) {
		return "", false
	}
	switch s[i] {
	case '.', ')', ':':
	default:
		return "", false
	}
	rest := s[i+1:]
	if rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
		return "", false
	}
	return strings.TrimSpace(rest), true
}

// programScopeHeading recognizes a section heading on a pasted program page.
func programScopeHeading(line string) (string, bool) {
	s := strings.TrimSpace(line)
	s = strings.TrimLeft(s, "#")
	s = strings.TrimSpace(s)
	s = strings.Trim(s, "*_ ")
	s = strings.TrimSuffix(s, ":")
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "("); i > 0 && strings.HasSuffix(s, ")") {
		s = strings.TrimSpace(s[:i])
	}
	key := strings.ToLower(strings.Join(strings.Fields(strings.NewReplacer("-", " ", "_", " ").Replace(s)), " "))
	switch key {
	case "in scope", "inscope", "in scope assets", "scope":
		return ProgramDirectionIn, true
	case "out of scope", "outofscope", "out scope", "outscope", "out of scope assets":
		return ProgramDirectionOut, true
	}
	return "", false
}

// parseProgramInScopeLine turns one in-scope line into the task scope row it
// becomes. Validation reuses ParseScopeLine, so the same guardrails apply as
// when the line is typed into a company or task scope box: no bare TLDs, no
// over-broad networks, and a wildcard only over a registrable domain.
func parseProgramInScopeLine(raw string) (ProgramScopeEntry, error) {
	parsed, err := ParseScopeLine(raw)
	if err != nil {
		return ProgramScopeEntry{}, err
	}
	entry := ProgramScopeEntry{}
	switch parsed.Kind {
	case "ip", "cidr":
		entry.Kind, entry.Value = parsed.Kind, parsed.Net
	case "domain":
		host, wildcard, err := scopeHostname(raw)
		if err != nil {
			return ProgramScopeEntry{}, err
		}
		if wildcard {
			entry.Kind, entry.Value = "root_domain", parsed.Domain
			entry.Note = "the domain and its subdomains"
			return entry, nil
		}
		if root, isApex := RootDomain(host); isApex || root == host {
			entry.Kind, entry.Value = "root_domain", root
			return entry, nil
		}
		// A single host the program lists on its own: a subdomain row, so the
		// task is not widened to the whole registrable domain.
		entry.Kind, entry.Value = "subdomain", host
	default:
		return ProgramScopeEntry{}, fmt.Errorf("not a domain, IP, CIDR or URL: %s", raw)
	}
	return entry, nil
}

// parseProgramOutOfScopeLine turns one out-of-scope line into the block rule it
// becomes.
func parseProgramOutOfScopeLine(raw string) (ProgramScopeEntry, error) {
	entry := ProgramScopeEntry{}
	if prefix, err := netip.ParsePrefix(raw); err == nil {
		parsed, err := ParseScopeLine(raw) // keeps the broad-network floors
		if err != nil {
			return ProgramScopeEntry{}, err
		}
		_ = prefix
		entry.Kind, entry.Value = "cidr", parsed.Net
		return entry, nil
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		entry.Kind, entry.Value = "exact_ip", addr.Unmap().String()
		return entry, nil
	}
	if !programScopeHasScheme(raw) && strings.Contains(strings.TrimPrefix(raw, "//"), "/") {
		return ProgramScopeEntry{}, fmt.Errorf("a URL out of scope needs its scheme, e.g. https://%s", strings.TrimPrefix(raw, "/"))
	}
	if programScopeHasScheme(raw) {
		host, _, err := scopeHostname(raw)
		if err != nil {
			return ProgramScopeEntry{}, fmt.Errorf("not a domain, IP, CIDR or URL: %s", raw)
		}
		if programScopeURLHasPath(raw) {
			entry.Kind, entry.Value = "exact_url", raw
			entry.Note = "this URL only, not the host"
			return entry, nil
		}
		// A bare origin blocks the host, which is what a program means by it. An
		// address origin is the same address as the bare form, so it becomes the
		// same exact_ip rule instead of failing as a domain.
		raw = host
		if addr, err := netip.ParseAddr(host); err == nil {
			entry.Kind, entry.Value = "exact_ip", addr.Unmap().String()
			return entry, nil
		}
	}
	host, wildcard, err := scopeHostname(raw)
	if err != nil {
		return ProgramScopeEntry{}, fmt.Errorf("not a domain, IP, CIDR or URL: %s", raw)
	}
	// A wildcard blocks the host the program wrote and everything below it. Using
	// the registrable domain would block *.api.example.com as example.com, which
	// takes in hosts the program did not exclude.
	suffix := host
	if root, isApex := RootDomain(host); wildcard || isApex || root == host {
		if !wildcard {
			suffix = root
		}
		pattern, err := ValidDomainSuffixPattern(suffix)
		if err != nil {
			return ProgramScopeEntry{}, err
		}
		entry.Kind, entry.Value = "domain_suffix", pattern
		entry.Note = "the domain and its subdomains"
		return entry, nil
	}
	pattern, err := ValidInterceptDomain(host)
	if err != nil {
		return ProgramScopeEntry{}, err
	}
	entry.Kind, entry.Value = "exact_domain", pattern
	entry.Note = "this host only"
	return entry, nil
}

func programScopeHasScheme(raw string) bool {
	lower := strings.ToLower(raw)
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

// programScopeURLHasPath reports whether a URL names something narrower than a
// host, so it becomes an exact_url rule rather than a host block.
func programScopeURLHasPath(raw string) bool {
	rest := raw
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		return true
	}
	slash := strings.Index(rest, "/")
	if slash < 0 {
		return false
	}
	return strings.Trim(rest[slash:], "/") != ""
}
