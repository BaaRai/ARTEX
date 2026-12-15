package knowledge

import "testing"

func TestClassifyMatch(t *testing.T) {
	cases := map[MatchKind]string{
		MatchExactVersion:  ConfidenceConfirmed,
		MatchVersionRange:  ConfidenceProbable,
		MatchTechNoVersion: ConfidenceUnknownVersion,
		MatchConfigCheck:   ConfidenceVerifiedConfig,
		MatchNameOnly:      ConfidencePotential,
	}
	for kind, want := range cases {
		if got := ClassifyMatch(kind); got != want {
			t.Errorf("ClassifyMatch(%d)=%q want %q", kind, got, want)
		}
		if !ValidConfidence(want) {
			t.Errorf("%q should be a valid confidence tier", want)
		}
	}
}

func TestNewMatchAttributesSource(t *testing.T) {
	p, err := Default()
	if err != nil {
		t.Fatalf("load pack: %v", err)
	}
	names := p.SourceNames()
	if len(names) == 0 {
		t.Skip("no embedded sources")
	}
	src := names[0]
	m, ok := p.NewMatch(src, Entry{ID: "X-1", Name: "example"}, MatchVersionRange, "version in affected range")
	if !ok {
		t.Fatalf("NewMatch returned not-ok for known source %q", src)
	}
	if m.Confidence != ConfidenceProbable {
		t.Errorf("confidence=%q want probable", m.Confidence)
	}
	if m.Source.Source != src {
		t.Errorf("source attribution=%q want %q", m.Source.Source, src)
	}
	if m.Source.License == "" && m.Source.SourceURL == "" {
		t.Error("expected attribution (license or source url) to be populated")
	}
	if _, ok := p.NewMatch("no-such-source", Entry{}, MatchNameOnly, ""); ok {
		t.Error("expected not-ok for unknown source")
	}
}
