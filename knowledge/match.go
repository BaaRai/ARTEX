package knowledge

// Confidence tiers for applying a knowledge entry to an observation (spec P1).
// They are evidence-based and named — never invented numeric scores — and are
// reported alongside the entry's source attribution so a finding can cite why a
// piece of knowledge was considered applicable and how certain the link is.
const (
	// ConfidenceConfirmed: the observed component version falls exactly within a
	// known-vulnerable version (exact match).
	ConfidenceConfirmed = "confirmed"
	// ConfidenceProbable: the observed version falls within a vulnerable range
	// but the exact build is not pinned.
	ConfidenceProbable = "probable"
	// ConfidenceUnknownVersion: the technology is identified but its version is
	// unknown, so vulnerability applicability cannot be ranged.
	ConfidenceUnknownVersion = "unknown_version"
	// ConfidencePotential: matched on name/keyword/technology only, no version
	// evidence.
	ConfidencePotential = "potential"
	// ConfidenceVerifiedConfig: a non-version configuration check was positively
	// confirmed (e.g. a missing security header observed in the response).
	ConfidenceVerifiedConfig = "verified_config"
)

// MatchKind describes how a knowledge entry was linked to an observation.
type MatchKind int

const (
	MatchExactVersion MatchKind = iota
	MatchVersionRange
	MatchTechNoVersion
	MatchNameOnly
	MatchConfigCheck
)

// ClassifyMatch maps how an entry matched an observation to a confidence tier.
func ClassifyMatch(kind MatchKind) string {
	switch kind {
	case MatchExactVersion:
		return ConfidenceConfirmed
	case MatchVersionRange:
		return ConfidenceProbable
	case MatchTechNoVersion:
		return ConfidenceUnknownVersion
	case MatchConfigCheck:
		return ConfidenceVerifiedConfig
	default:
		return ConfidencePotential
	}
}

var validConfidence = map[string]bool{
	ConfidenceConfirmed: true, ConfidenceProbable: true, ConfidenceUnknownVersion: true,
	ConfidencePotential: true, ConfidenceVerifiedConfig: true,
}

// ValidConfidence reports whether c is a known confidence tier.
func ValidConfidence(c string) bool { return validConfidence[c] }

// Match links a knowledge entry to an observation with a confidence tier and
// the source attribution the entry came from, so the reasoning is auditable.
type Match struct {
	Entry      Entry      `json:"entry"`
	Source     SourceInfo `json:"source"`
	Confidence string     `json:"confidence"`
	Kind       MatchKind  `json:"-"`
	Rationale  string     `json:"rationale"`
}

// NewMatch builds a Match, attaching the pack's attribution for the entry's
// source and the classified confidence tier. ok is false when the source is not
// in the pack.
func (p *Pack) NewMatch(sourceName string, entry Entry, kind MatchKind, rationale string) (Match, bool) {
	info, ok := p.SourceInfo(sourceName)
	if !ok {
		return Match{}, false
	}
	return Match{
		Entry:      entry,
		Source:     info,
		Confidence: ClassifyMatch(kind),
		Kind:       kind,
		Rationale:  rationale,
	}, true
}
