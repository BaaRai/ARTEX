// Package benchmarks provides the scoring model for ARTEX's automated
// benchmarking (spec P3): comparing what an assessment found against a known
// ground-truth baseline for a deliberately-vulnerable fixture, and computing
// detection quality. It is pure and offline — it never contacts a target and
// never runs a fixture. Running a benchmark against a live fixture is gated on
// the operator choosing which fixtures to stand up (the spec requires asking);
// this package only scores results that were produced separately.
package benchmarks

import "sort"

// Confusion is the confusion matrix of a benchmark run.
type Confusion struct {
	TruePositives  int `json:"true_positives"`
	FalsePositives int `json:"false_positives"`
	FalseNegatives int `json:"false_negatives"`
	TrueNegatives  int `json:"true_negatives"`
}

// Metrics are the derived detection-quality metrics. Rates are in [0,1]; a
// denominator of zero yields 0 (reported, never NaN).
type Metrics struct {
	Confusion
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	F1        float64 `json:"f1"`
}

func ratio(num, den int) float64 {
	if den == 0 {
		return 0
	}
	return float64(num) / float64(den)
}

// Compute derives precision/recall/F1 from a confusion matrix.
func (c Confusion) Compute() Metrics {
	p := ratio(c.TruePositives, c.TruePositives+c.FalsePositives)
	r := ratio(c.TruePositives, c.TruePositives+c.FalseNegatives)
	f1 := 0.0
	if p+r > 0 {
		f1 = 2 * p * r / (p + r)
	}
	return Metrics{Confusion: c, Precision: p, Recall: r, F1: f1}
}

// Baseline is the ground truth for a fixture: the set of expected finding keys
// (a stable identifier per intended vulnerability, e.g. "sqli-login" or a
// CWE/WSTG id) that a complete assessment should surface.
type Baseline struct {
	Fixture  string   `json:"fixture"`
	Expected []string `json:"expected"`
}

// Score compares the finding keys an assessment produced against a baseline and
// returns the confusion matrix and metrics. Keys are matched case-sensitively
// after de-duplication. producedExtras (keys produced but not expected) count as
// false positives; expected keys not produced count as false negatives. There
// is no true-negative universe for open-ended discovery, so TrueNegatives stays
// 0 and precision/recall/F1 are the meaningful measures.
func Score(baseline Baseline, produced []string) Metrics {
	expected := toSet(baseline.Expected)
	got := toSet(produced)
	var c Confusion
	for k := range got {
		if _, ok := expected[k]; ok {
			c.TruePositives++
		} else {
			c.FalsePositives++
		}
	}
	for k := range expected {
		if _, ok := got[k]; !ok {
			c.FalseNegatives++
		}
	}
	return c.Compute()
}

// Missed returns the expected keys the assessment did not produce, sorted. It
// normalizes the expected keys through toSet first (dropping empties and
// duplicates) so its view of "expected" matches Score exactly — otherwise an
// empty or duplicate expected key could appear as missed while Score counted no
// false negative for it.
func Missed(baseline Baseline, produced []string) []string {
	got := toSet(produced)
	expected := toSet(baseline.Expected)
	var out []string
	for k := range expected {
		if _, ok := got[k]; !ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func toSet(xs []string) map[string]struct{} {
	m := make(map[string]struct{}, len(xs))
	for _, x := range xs {
		if x != "" {
			m[x] = struct{}{}
		}
	}
	return m
}
