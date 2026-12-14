// Package cvss is a pure-Go (no dependencies) CVSS v3.1 base score calculator.
// Weights and formulas mirror the official FIRST CVSS v3.1 calculator
// (first.org/_/cvsscalc31.js: exploitability coefficient 8.22, scope 1.08,
// spec roundup) so ARTEx scores match NVD byte-for-byte on the same vector.
// Temporal and environmental metrics may appear in the stored vector string
// but never enter the BASE score; AnalyzeEnvironmental scores them separately
// per spec 7.3 (recorded decision, onda 5 + wave 12 completion).
package cvss

import (
	"fmt"
	"math"
	"strings"
)

// Analysis is the result of scoring a CVSS v3.1 vector string.
type Analysis struct {
	Vector   string  // canonical vector ("CVSS:3.1/" label, codes/values uppercased, token order kept)
	Base     float64 // v3.1 base score with spec roundup (ceil(x*10)/10)
	Severity string  // none | low | medium | high | critical
}

// Official FIRST v3.1 weights (cvsscalc31.js "Weight" table).
var (
	wAV          = map[string]float64{"N": .85, "A": .62, "L": .55, "P": .2}
	wAC          = map[string]float64{"L": .77, "H": .44}
	wUI          = map[string]float64{"N": .85, "R": .62}
	wCI          = map[string]float64{"N": 0, "L": .22, "H": .56}
	wPRUnchanged = map[string]float64{"N": .85, "L": .62, "H": .27}
	wPRChanged   = map[string]float64{"N": .85, "L": .68, "H": .5}
	wScope       = map[string]float64{"U": 6.42, "C": 7.52}
	exploitCoeff = 8.22
	scopeCoeff   = 1.08
)

// Environmental weights (spec 7.4 Table 16): requirements, temporal codes.
// X always scores like the highest defined value of its metric.
var (
	wReq = map[string]float64{"X": 1, "M": 1, "H": 1.5, "L": 0.5}
	wE   = map[string]float64{"X": 1, "H": 1, "F": 0.97, "P": 0.94, "U": 0.91}
	wRL  = map[string]float64{"X": 1, "U": 1, "W": 0.97, "T": 0.96, "O": 0.95}
	wRC  = map[string]float64{"X": 1, "C": 1, "R": 0.96, "U": 0.92}
)

// everyMetric lists all v3.1 metric codes with their valid values. The first
// eight are the required BASE metrics; temporal/environmental ones are accepted
// in the vector string but ignored by the base score.
var everyMetric = []struct {
	Code   string
	Values string
}{
	{"AV", "NALP"},
	{"AC", "LH"},
	{"PR", "NLH"},
	{"UI", "NR"},
	{"S", "UC"},
	{"C", "NLH"},
	{"I", "NLH"},
	{"A", "NLH"},
	{"E", "XUPFH"},
	{"RL", "XOTWU"},
	{"RC", "XURC"},
	{"CR", "XLMH"},
	{"IR", "XLMH"},
	{"AR", "XLMH"},
	{"MAV", "XNALP"},
	{"MAC", "XLH"},
	{"MPR", "XNLH"},
	{"MUI", "XNR"},
	{"MS", "XUC"},
	{"MC", "XNLH"},
	{"MI", "XNLH"},
	{"MA", "XNLH"},
}

const baseMetricCount = 8 // AV..A: all must be present exactly once

// parseVector validates and normalizes a vector string: strips the optional
// CVSS:3.1 prefix, uppercases codes/values, rejects malformed segments,
// duplicates, unknown codes and missing BASE metrics. Returns the metric map
// plus the input token order (the canonical form preserves it).
func parseVector(vector string) (map[string]string, []string, error) {
	v := strings.TrimSpace(vector)
	const prefix = "CVSS:3.1/"
	if len(v) >= len(prefix) && strings.EqualFold(v[:len(prefix)], prefix) {
		v = v[len(prefix):]
	}

	metrics := make(map[string]string)
	var order []string
	for _, part := range strings.Split(v, "/") {
		i := strings.Index(part, ":")
		if i <= 0 || i == len(part)-1 {
			return nil, nil, fmt.Errorf("cvss: malformed vector segment %q", part)
		}
		code := strings.ToUpper(part[:i])
		value := strings.ToUpper(part[i+1:])
		if _, dup := metrics[code]; dup {
			return nil, nil, fmt.Errorf("duplicate metric %s", code)
		}
		if !metricValues(code).Contains(value) {
			return nil, nil, fmt.Errorf("bad metric %s: invalid value %q", code, value)
		}
		metrics[code] = value
		order = append(order, code)
	}
	for k := 0; k < baseMetricCount; k++ {
		if _, ok := metrics[everyMetric[k].Code]; !ok {
			return nil, nil, fmt.Errorf("missing metric %s", everyMetric[k].Code)
		}
	}
	return metrics, order, nil
}

// Analyze scores a CVSS v3.1 base vector string. The optional "CVSS:3.1/"
// prefix is accepted; metric codes must be complete (case-insensitive) and
// values valid per metric. On error the message names the offending metric
// code (e.g. "bad metric AV", "missing metric PR").
func Analyze(vector string) (Analysis, error) {
	metrics, order, err := parseVector(vector)
	if err != nil {
		return Analysis{}, err
	}

	scope := metrics["S"]
	iss := 1 - (1-wCI[metrics["C"]])*(1-wCI[metrics["I"]])*(1-wCI[metrics["A"]])
	impact := wScope[scope] * iss
	if scope == "C" {
		impact = wScope["C"]*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	wPR := wPRUnchanged
	if scope == "C" {
		wPR = wPRChanged
	}
	exploitability := exploitCoeff * wAV[metrics["AV"]] * wAC[metrics["AC"]] * wPR[metrics["PR"]] * wUI[metrics["UI"]]

	var base float64
	if impact > 0 {
		sum := exploitability + impact
		if scope == "C" {
			sum *= scopeCoeff
		}
		if sum > 10 {
			sum = 10
		}
		base = roundUp1(sum)
	}

	canonical := make([]string, len(order))
	for i, code := range order {
		canonical[i] = code + ":" + metrics[code]
	}
	// Spec §6: a v3.1 vector string starts with its CVSS:3.1 label.
	return Analysis{Vector: "CVSS:3.1/" + strings.Join(canonical, "/"), Base: base, Severity: severityFor(base)}, nil
}

// metricValues returns the valid values for a metric code; unknown codes yield
// an empty set so the caller reports them as "bad metric".
func metricValues(code string) stringSet {
	for _, m := range everyMetric {
		if m.Code == code {
			return newStringSet(m.Values)
		}
	}
	return stringSet{}
}

// roundUp1 implements the spec ROUNDUP exactly as the official FIRST
// calculator: quantize to 1e-5, keep exact boundaries, otherwise step up one.
func roundUp1(x float64) float64 {
	u := int64(math.Round(x * 1e5))
	if u <= 0 {
		return 0
	}
	if u%10000 == 0 {
		return float64(u) / 1e5
	}
	return (float64(u/10000) + 1) / 10
}

// severityFor maps a base score onto the official rating bands
// (none 0, low 0.1-3.9, medium 4-6.9, high 7-8.9, critical 9-10).
func severityFor(s float64) string {
	switch {
	case s <= 0:
		return "none"
	case s < 4:
		return "low"
	case s < 7:
		return "medium"
	case s < 9:
		return "high"
	default:
		return "critical"
	}
}

type stringSet struct {
	s string
}

func newStringSet(s string) stringSet { return stringSet{s: s} }

func (st stringSet) Contains(v string) bool {
	return st.s != "" && strings.Contains(st.s, v) && len(v) == 1
}
