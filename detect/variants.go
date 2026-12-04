package detect

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Native rule variants (issue #96). A variant is a rule in the native language of the technology the finding was
// found in (a WAF, Suricata, YARA), written by the model from one Sigma rule the server already accepted. No
// server-side compiler checks it, so it is stored as unvalidated, under its Sigma rule, and every view says so.
//
// The model writes only the formats of NativeFormats. KQL is not among them: the epic's owner decision is that no
// model-written KQL exists; a KQL variant would be compiled by the server from the Sigma text, not written.

// NativeFormats are the variant formats a model may write, in the order they are offered.
var NativeFormats = []string{"waf_imperva", "waf_f5", "suricata", "yara"}

// Limits of the variant step.
const (
	MaxVariants     = 8 // variants of one run
	MaxVariantTitle = 200
)

// variantCaps is the size cap of a variant body, per format, in bytes.
var variantCaps = map[string]int{"suricata": 1024, "waf_imperva": 4096, "waf_f5": 4096, "yara": 4096}

// IsNativeFormat reports whether format is one a model may write as a variant.
func IsNativeFormat(format string) bool {
	_, ok := variantCaps[format]
	return ok
}

// MaxVariantBytes is the size cap of a variant body of the format (0 for a format that has none).
func MaxVariantBytes(format string) int { return variantCaps[format] }

// VariantFormats is the native formats the routing lists for the pair, in NativeFormats order: what a variant of a
// Sigma rule of that technology and data source may be. A pair that is not a route has none.
func (r Routing) VariantFormats(technology, dataSource string) []string {
	var out []string
	for _, x := range r.Routes {
		if x.DataSource != dataSource || !strings.EqualFold(x.Technology, technology) {
			continue
		}
		for _, f := range NativeFormats {
			for _, rf := range x.Formats {
				if rf == f && !contains(out, f) {
					out = append(out, f)
				}
			}
		}
	}
	return out
}

// FormatsFor is every format the routing lists for the pair, sigma and kql included: what the database checks a
// stored variant against.
func (r Routing) FormatsFor(technology, dataSource string) []string {
	var out []string
	for _, x := range r.Routes {
		if x.DataSource != dataSource || !strings.EqualFold(x.Technology, technology) {
			continue
		}
		for _, f := range x.Formats {
			if !contains(out, f) {
				out = append(out, f)
			}
		}
	}
	return out
}

// HasNativeRoute reports whether any route lists a native format. A run for which none does makes no variant
// call and reserves no budget for it.
func (r Routing) HasNativeRoute() bool {
	for _, x := range r.Routes {
		if len(r.VariantFormats(x.Technology, x.DataSource)) > 0 {
			return true
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

var (
	suricataRe  = regexp.MustCompile(`^alert\s+[A-Za-z0-9_-]+\s+\S+\s+\S+\s+(->|<>)\s+\S+\s+\S+\s+\(.*\)$`)
	suricataID  = regexp.MustCompile(`(^|[;\s(])sid\s*:\s*[0-9]+\s*;`)
	suricataMsg = regexp.MustCompile(`(^|[;\s(])msg\s*:\s*"`)
	yaraRule    = regexp.MustCompile(`(?m)^\s*((private|global)\s+)*rule\s+[A-Za-z_][A-Za-z0-9_]*\s*(:[^{]*)?\{`)
	yaraCond    = regexp.MustCompile(`\bcondition\s*:`)
)

// CheckVariantBody is the single check of a variant's text, shared by the engine's parser, the agent's recording
// tool and the database: a size cap per format, no NUL or control characters, and a cheap shape check where one
// exists. It cannot say the rule is correct, only that it is not obviously something else. It returns "" for a
// good body and otherwise a stable code (variant_format, variant_size, variant_chars, variant_shape).
func CheckVariantBody(format, body string) string {
	limit, ok := variantCaps[format]
	if !ok {
		return "variant_format"
	}
	if len(body) == 0 || len(body) > limit {
		return "variant_size"
	}
	if !utf8.ValidString(body) {
		return "variant_chars"
	}
	for _, c := range body {
		if c == '\n' || c == '\t' || c == '\r' {
			continue
		}
		if c < 0x20 || c == 0x7f || (c >= 0x80 && c < 0xa0) {
			return "variant_chars"
		}
	}
	switch format {
	case "suricata":
		// One alert rule on one line: the action is alert (a variant detects, it never drops or rejects), the
		// header has the seven fields, the options are in parentheses, and msg and sid are present.
		if strings.ContainsAny(body, "\r\n") || !suricataRe.MatchString(body) || !suricataMsg.MatchString(body) || !suricataID.MatchString(body) {
			return "variant_shape"
		}
		if (strings.Count(body, `"`)-strings.Count(body, `\"`))%2 != 0 {
			return "variant_shape"
		}
	case "yara":
		t := strings.TrimSpace(body)
		if !yaraRule.MatchString(t) || !yaraCond.MatchString(t) || !strings.HasSuffix(t, "}") {
			return "variant_shape"
		}
	case "waf_imperva", "waf_f5":
		if strings.TrimSpace(body) == "" {
			return "variant_shape"
		}
	}
	return ""
}

// CheckVariant checks one variant of a Sigma rule of the pair (technology, dataSource): its format is one the
// routing lists for that pair and its body passes CheckVariantBody. It returns "" or a stable code
// (variant_format_not_offered, or one of CheckVariantBody's).
func CheckVariant(format, body, technology, dataSource string, routing Routing) string {
	if !IsNativeFormat(format) {
		return "variant_format"
	}
	if !contains(routing.VariantFormats(technology, dataSource), format) {
		return "variant_format_not_offered"
	}
	return CheckVariantBody(format, body)
}

// ---- shape V --------------------------------------------------------------------------------------------------

// VParent is a Sigma rule the variant step may attach variants to: a label code assigned (r1..rN), the stage, the
// route of the rule and the Sigma text the server accepted. The text is framed as data in the prompt.
type VParent struct {
	Label      string
	Stage      string
	Technology string
	DataSource string
	Sigma      string
}

// VRule is one variant as the model wrote it. Rule is a label of VParent.
type VRule struct {
	Rule         string `json:"rule"`
	Format       string `json:"format"`
	Title        string `json:"title"`
	Body         string `json:"body"`
	Covers       string `json:"covers"`
	DoesNotCover string `json:"does_not_cover"`
}

type shapeV struct {
	V        int     `json:"v"`
	Variants []VRule `json:"variants"`
}

// VDropped is a variant rejected on its own, with the code that rejected it. It is counted, not stored.
type VDropped struct {
	Rule VRule
	Code string
}

// VResult is a parsed shape V.
type VResult struct {
	Variants []VRule
	Dropped  []VDropped
}

// ParseV parses the answer of the variant step. Envelope-level problems (not JSON, an unknown field, a rule label
// that code did not assign, a format outside NativeFormats, too many variants, one format twice for one rule) reject
// the whole answer. A variant whose format the routing does not list for its rule, whose text fails the check or
// whose fields are too long is dropped on its own. An empty list is a valid answer: the model may decline.
func ParseV(text string, parents []VParent, routing Routing) (*VResult, error) {
	raw, err := strictObject(text)
	if err != nil {
		return nil, err
	}
	var s shapeV
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, classifyDecode(err)
	}
	if s.V != 1 {
		return nil, reject("bad_version", "v")
	}
	if len(s.Variants) > MaxVariants {
		return nil, reject("too_many_variants", "variants")
	}
	byLabel := map[string]VParent{}
	for _, p := range parents {
		byLabel[p.Label] = p
	}
	seen := map[string]bool{}
	out := &VResult{}
	for _, v := range s.Variants {
		p, ok := byLabel[v.Rule]
		if !ok {
			return nil, reject("unknown_rule", "variants.rule")
		}
		if !IsNativeFormat(v.Format) {
			return nil, reject("bad_enum", "variants.format")
		}
		key := v.Rule + "\x00" + v.Format
		if seen[key] {
			return nil, reject("variant_twice", "variants")
		}
		seen[key] = true
		v.Body = strings.TrimSpace(v.Body)
		if utf8.RuneCountInString(v.Title) > MaxVariantTitle || utf8.RuneCountInString(v.Covers) > 400 || utf8.RuneCountInString(v.DoesNotCover) > 400 {
			v.Title, v.Covers, v.DoesNotCover = "", "", ""
			out.Dropped = append(out.Dropped, VDropped{Rule: v, Code: "field_too_long"})
			continue
		}
		if code := CheckVariant(v.Format, v.Body, p.Technology, p.DataSource, routing); code != "" {
			out.Dropped = append(out.Dropped, VDropped{Rule: v, Code: code})
			continue
		}
		out.Variants = append(out.Variants, v)
	}
	return out, nil
}

// ---- prompt ---------------------------------------------------------------------------------------------------

// SystemVariants is the system prompt of the variant step.
const SystemVariants = commonRules + `

Task: for each Sigma rule given below, write the native variant of that rule for the formats offered for it, when you can express the same detection in that format. The variant is derived from the Sigma rule only: use its fields, values and condition, and the reconstruction for context. Do not add anything the rule does not detect and do not broaden it. Skip a rule or a format you cannot express faithfully; an empty list is a valid answer.
Shape (all keys required, no other keys):
{"v":1,"variants":[{"rule":"r1","format":"<a format offered for that rule>","title":"<=200","body":"<the native rule text>","covers":"<=400","does_not_cover":"<=400"}]}
Formats: "suricata" is exactly one line: alert <protocol> <src> <sport> -> <dst> <dport> (msg:"..."; <options>; sid:<number>; rev:1;) and at most 1024 bytes. "waf_imperva" and "waf_f5" are the rule text of the WAF's custom policy or signature, at most 4096 bytes, plain text. "yara" is one rule: rule <name> { strings: ... condition: ... } at most 4096 bytes. At most one variant per rule and format, eight in total. The server does not compile or run these rules: they are stored as not validated.`

// VariantsUser builds the user message of the variant step. It carries the accepted Sigma rules and the parsed
// reconstruction only, each framed as data: never traffic, trace or finding text.
func VariantsUser(r *ShapeR, parents []VParent, routing Routing, f Framer) string {
	var b strings.Builder
	b.WriteString(f.Intro())
	b.WriteString("\n\n")
	if r != nil {
		b.WriteString(f.Wrap("reconstruction", jsonLine(r)))
		b.WriteString("\n")
	}
	for _, p := range parents {
		b.WriteString("Rule " + p.Label + " (code-owned): stage " + p.Stage + ", technology " + jsonLine(p.Technology) + ", data source " + p.DataSource +
			", offered formats " + jsonLine(routing.VariantFormats(p.Technology, p.DataSource)) + "\n")
		b.WriteString(f.Wrap("sigma_"+p.Label, p.Sigma))
		b.WriteString("\n")
	}
	b.WriteString("Write the variants now, in the required shape.")
	return b.String()
}

// FitVariantInput keeps the variant message within the budget: the reconstruction is context only and goes first when
// the whole does not fit, then the last rules (a rule that is cut gets no variant). It never changes a rule's text.
func FitVariantInput(r *ShapeR, parents []VParent, routing Routing, f Framer, budget int) (*ShapeR, []VParent) {
	if len(VariantsUser(r, parents, routing, f)) <= budget {
		return r, parents
	}
	for len(parents) > 0 && len(VariantsUser(nil, parents, routing, f)) > budget {
		parents = parents[:len(parents)-1]
	}
	return nil, parents
}

// VariantSummary is the sentence the run summary gains when native variants were considered: counts only.
func VariantSummary(recorded, dropped int) string {
	if recorded == 0 && dropped == 0 {
		return ""
	}
	s := " " + itoa(recorded) + " native variant(s) recorded, not validated"
	if dropped > 0 {
		s += ", " + itoa(dropped) + " rejected by the server check"
	}
	return s + "."
}
