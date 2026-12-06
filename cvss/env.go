package cvss

import "math"

// Environmental is the result of scoring a full CVSS v3.1 vector (base plus
// temporal/environmental codes) per spec 7.3.
type Environmental struct {
	Score    float64 // EnvironmentalScore with the spec's double Roundup
	Severity string  // none | low | medium | high | critical
}

// AnalyzeEnvironmental scores the environmental dimension of a vector per spec
// §7.3/§7.4. Every X (or absent) modified metric falls back to its base
// counterpart; every requirement/code X scores like the highest defined value
// (weight 1); MISS is capped at 0.915; the score carries the spec's double
// Roundup (inner on ModifiedImpact+ModifiedExploitability, outer after the
// temporal weights).
func AnalyzeEnvironmental(vector string) (Environmental, error) {
	metrics, _, err := parseVector(vector)
	if err != nil {
		return Environmental{}, err
	}

	// Modified CIA values fall back to the base metrics when X/absent.
	ciaValue := func(mod, base string) string {
		if v := metrics[mod]; v != "" && v != "X" {
			return v
		}
		return metrics[base]
	}
	mc := wCI[ciaValue("MC", "C")]
	mi := wCI[ciaValue("MI", "I")]
	ma := wCI[ciaValue("MA", "A")]

	// Requirements weight the modified impacts (CR/IR/AR X|M = 1).
	cr, ir, ar := wReq["X"], wReq["X"], wReq["X"]
	if v, ok := wReq[metrics["CR"]]; ok {
		cr = v
	}
	if v, ok := wReq[metrics["IR"]]; ok {
		ir = v
	}
	if v, ok := wReq[metrics["AR"]]; ok {
		ar = v
	}

	miss := 1 - (1-cr*mc)*(1-ir*mi)*(1-ar*ma)
	if miss > 0.915 {
		miss = 0.915
	}

	modScope := metrics["S"]
	if v := metrics["MS"]; v != "" && v != "X" {
		modScope = v
	}
	modImpact := 6.42 * miss
	if modScope == "C" {
		// Spec §7.3: 7.52 × (MISS − 0.029) − 3.25 × (MISS × 0.9731 − 0.02)^13.
		// The 0.9731 factor is LINEAR in MISS (v3.0 used ^15 with no factor); the
		// v3.1 change exists precisely so raising a requirement never lowers the
		// score. Reading it as MISS^0.9731 costs up to 0.3 on changed-scope vectors.
		modImpact = 7.52*(miss-0.029) - 3.25*math.Pow(miss*0.9731-0.02, 13)
	}

	prTable := wPRUnchanged
	if modScope == "C" {
		prTable = wPRChanged
	}
	mav := wAV[fallbackMetric(metrics, "MAV", "AV")]
	mac := wAC[fallbackMetric(metrics, "MAC", "AC")]
	mpr := prTable[fallbackMetric(metrics, "MPR", "PR")]
	mui := wUI[fallbackMetric(metrics, "MUI", "UI")]
	modExpl := exploitCoeff * mav * mac * mpr * mui

	if modImpact <= 0 {
		return Environmental{Score: 0, Severity: severityFor(0)}, nil
	}
	sum := modImpact + modExpl
	if modScope == "C" {
		sum *= scopeCoeff
	}
	if sum > 10 {
		sum = 10
	}
	env := roundUp1(sum) // inner Roundup per spec 7.3
	temporal := temporalWeight(metrics["E"], wE) *
		temporalWeight(metrics["RL"], wRL) *
		temporalWeight(metrics["RC"], wRC)
	score := roundUp1(env * temporal) // outer Roundup
	return Environmental{Score: score, Severity: severityFor(score)}, nil
}

// HasEnvironmentalMetrics reports whether a vector carries at least one DEFINED
// temporal or environmental metric (anything past the eight base codes whose
// value is not X). Base-only vectors — including ones that spell every extra
// code out as X — score identically under both formulas, so a caller uses this
// to avoid publishing the same number twice.
func HasEnvironmentalMetrics(vector string) bool {
	metrics, order, err := parseVector(vector)
	if err != nil {
		return false
	}
	base := make(map[string]bool, baseMetricCount)
	for k := 0; k < baseMetricCount; k++ {
		base[everyMetric[k].Code] = true
	}
	for _, code := range order {
		if !base[code] && metrics[code] != "X" {
			return true
		}
	}
	return false
}

// fallbackMetric resolves a modified code to its value, or to the base metric
// when the modified code is X or absent.
func fallbackMetric(metrics map[string]string, mod, base string) string {
	if v := metrics[mod]; v != "" && v != "X" {
		return v
	}
	return metrics[base]
}

// temporalWeight looks up a temporal code, treating an empty value as X.
func temporalWeight(value string, table map[string]float64) float64 {
	if v, ok := table[value]; ok {
		return v
	}
	return table["X"]
}
