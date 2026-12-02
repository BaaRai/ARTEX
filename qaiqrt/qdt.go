package qaiqrt

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var qdtKeySizeRE = regexp.MustCompile(`(?i)(1024|2048|3072|4096)\s*bit|RSA[_-]?(1024|2048|3072|4096)|AES[_-]?(128|192|256)`)

func DefaultQDTHorizons() []QDTHorizon {
	return []QDTHorizon{
		{Label: "optimistic", Year: 2030, Confidence: 0.2, Note: "aggressive fault-tolerant scaling"},
		{Label: "base", Year: 2035, Confidence: 0.5, Note: "planning baseline"},
		{Label: "conservative", Year: 2045, Confidence: 0.3, Note: "slow, regulated adoption"},
	}
}

func ComputeQDT(g *Graph, run *RunResult, in QDTInput) *QDTRun {
	now := in.NowYear
	if now <= 0 {
		now = time.Now().Year()
	}
	horizons := append([]QDTHorizon(nil), in.Horizons...)
	if len(horizons) == 0 {
		horizons = DefaultQDTHorizons()
	}
	for i := range horizons {
		if horizons[i].Label == "" {
			horizons[i].Label = fmt.Sprintf("scenario-%d", i+1)
		}
		if horizons[i].Confidence < 0 {
			horizons[i].Confidence = 0
		}
	}
	totalConfidence := 0.0
	for _, h := range horizons {
		totalConfidence += h.Confidence
	}
	if totalConfidence <= 0 {
		for i := range horizons {
			horizons[i].Confidence = 1 / float64(len(horizons))
		}
		totalConfidence = 1
	}
	expectedYear := 0.0
	for _, h := range horizons {
		expectedYear += float64(h.Year) * (h.Confidence / totalConfidence)
	}
	if expectedYear <= float64(now) {
		expectedYear = float64(now + 1)
	}
	retentionDefault := in.DefaultRetentionYears
	if retentionDefault <= 0 {
		retentionDefault = 7
	}
	candidates := []Candidate(nil)
	if run != nil && len(run.Candidates) > 0 {
		candidates = run.Candidates
	} else {
		candidates = BuildCandidates(g, 0)
	}
	out := &QDTRun{
		GraphID:  graphIDOrZero(g),
		QRTRunID: runIDOrZero(run),
		TaskID:   graphTaskOrZero(g, run),
		Horizons: horizons,
		Entries:  []QDTEntry{},
		Summary:  map[string]float64{},
	}
	if len(candidates) == 0 {
		out.Warning = "no migration candidates were available; build a QRT graph and run qaiqrt_optimize first"
		return out
	}
	nodes := map[string]*Node{}
	if g != nil {
		for k, n := range g.Nodes {
			nodes[k] = n
		}
	}
	for _, c := range candidates {
		ruleID, algorithm, replacement, impact, severity := candidateCrypto(c, nodes)
		retention := retentionDefault
		if v, ok := in.Retention[ruleID]; ok && v > 0 {
			retention = v
		}
		for _, aid := range c.AssetIDs {
			if v, ok := in.Retention[strconv.FormatInt(aid, 10)]; ok && v > 0 {
				retention = v
				break
			}
		}
		factor := algorithmFactor(ruleID, impact, c, nodes)
		decryptBy := float64(now) + (expectedYear-float64(now))*factor
		if decryptBy <= float64(now) {
			decryptBy = float64(now + 1)
		}
		halfLife := decryptBy - float64(now)
		leadYears := leadTimeYears(c.Cost)
		if in.BudgetMonths > 0 {
			leadYears = math.Max(0.25, in.BudgetMonths/12)
		}
		deadline := decryptBy - leadYears
		spread := math.Max(1.5, halfLife*0.18)
		severityWeight := severityWeight(severity)
		impactWeight := impactWeight(impact)
		exposure := exposureWeight(c.Evidence)
		riskNow := qdtRisk(float64(now), decryptBy, spread, severityWeight, impactWeight, exposure)
		riskAtRetention := qdtRisk(float64(now)+retention, decryptBy, spread, severityWeight, impactWeight, exposure)
		retentionExpiry := float64(now) + retention
		safeUntil := math.Min(decryptBy, retentionExpiry)
		status := "open"
		if retentionExpiry <= decryptBy {
			status = "outlived"
		} else if deadline <= float64(now) {
			status = "closed"
		} else if deadline-float64(now) <= 2 {
			status = "urgent"
		}
		confidence := evidenceConfidence(c.Evidence)
		owner := lookupQDTText(in.Owners, ruleID, c.AssetIDs, "unassigned")
		thirdParty := lookupQDTBool(in.ThirdParty, ruleID, c.AssetIDs, false)
		exposureStatus := qdtExposureStatus(retentionExpiry+leadYears, expectedYear)
		priority := round2(priorityScore(riskAtRetention, severity, confidence, exposureStatus))
		wave := migrationWave(priority, exposureStatus)
		details := make([]QDTHorizon, 0, len(horizons))
		for _, h := range horizons {
			hy := float64(now) + (float64(h.Year)-float64(now))*factor
			details = append(details, QDTHorizon{
				Label: h.Label, Year: int(math.Round(hy)), Confidence: h.Confidence,
				Note: fmt.Sprintf("risk at retention %.2f", qdtRisk(retentionExpiry, hy, math.Max(1.5, hy-float64(now))*0.18, severityWeight, impactWeight, exposure)),
			})
		}
		out.Entries = append(out.Entries, QDTEntry{
			Key: c.Key, RuleID: ruleID, Algorithm: algorithm, AssetIDs: c.AssetIDs,
			Evidence: c.Evidence, RetentionYears: retention,
			CryptoHalfLifeYears: round2(halfLife), DecryptByYear: round2(decryptBy),
			SafeUntilYear: round2(safeUntil), MigrationDeadlineYear: round2(deadline),
			LeadTimeMonths: int(math.Round(leadYears * 12)), RiskNow: round2(riskNow),
			RiskAtRetention: round2(riskAtRetention), MigrationCost: c.Cost,
			WindowStatus: status, ExposureStatus: exposureStatus,
			EvidenceConfidence: confidence, Criticality: severity, Owner: owner,
			ThirdParty: thirdParty, PriorityScore: priority, MigrationWave: wave,
			Replacement: replacement, NIST: c.NIST, HorizonDetails: details,
		})
	}
	sort.SliceStable(out.Entries, func(i, j int) bool {
		if out.Entries[i].RiskAtRetention != out.Entries[j].RiskAtRetention {
			return out.Entries[i].RiskAtRetention > out.Entries[j].RiskAtRetention
		}
		return out.Entries[i].Key < out.Entries[j].Key
	})
	var riskSum, maxRisk float64
	earliest := math.MaxFloat64
	urgent, closed, open := 0, 0, 0
	waves := map[int]int{}
	exposed, borderline := 0, 0
	for _, e := range out.Entries {
		riskSum += e.RiskAtRetention
		maxRisk = math.Max(maxRisk, e.RiskAtRetention)
		if e.MigrationDeadlineYear < earliest {
			earliest = e.MigrationDeadlineYear
		}
		switch e.WindowStatus {
		case "urgent":
			urgent++
		case "closed":
			closed++
		case "open":
			open++
		}
		waves[e.MigrationWave]++
		if e.ExposureStatus == "yes" {
			exposed++
		}
		if e.ExposureStatus == "borderline" {
			borderline++
		}
	}
	out.Summary = map[string]float64{
		"avg_risk":           round2(riskSum / float64(len(out.Entries))),
		"max_risk":           round2(maxRisk),
		"urgent":             float64(urgent),
		"closed":             float64(closed),
		"open":               float64(open),
		"exposed":            float64(exposed),
		"borderline":         float64(borderline),
		"wave1":              float64(waves[1]),
		"wave2":              float64(waves[2]),
		"wave3":              float64(waves[3]),
		"wave4":              float64(waves[4]),
		"earliest_deadline":  round2(earliest),
		"expected_crqc_year": round2(expectedYear),
	}
	return out
}

func candidateCrypto(c Candidate, nodes map[string]*Node) (ruleID, algorithm, replacement, impact, severity string) {
	for _, id := range c.AlgorithmIDs {
		if n, ok := nodes[id]; ok && len(n.PQC) > 0 {
			p := n.PQC[0]
			return p.ID, p.Algorithm, p.Replacement, p.QuantumImpact, p.Severity
		}
	}
	for _, key := range sortedNodeKeys(nodes) {
		n := nodes[key]
		if n.Kind == NodeAlgorithm && len(n.PQC) > 0 {
			p := n.PQC[0]
			return p.ID, p.Algorithm, p.Replacement, p.QuantumImpact, p.Severity
		}
	}
	return "unknown", c.Title, c.NISTString(), "shor", "high"
}

func algorithmFactor(ruleID, impact string, c Candidate, nodes map[string]*Node) float64 {
	base := 1.0
	switch impact {
	case "shor":
		base = 0.9
	case "grover":
		base = 1.55
	case "protocol", "none-hash":
		base = 1.15
	}
	evidence := strings.ToLower(c.Summary + " " + c.Title)
	for _, id := range c.AlgorithmIDs {
		if n, ok := nodes[id]; ok {
			evidence += " " + strings.ToLower(n.Label)
			for _, e := range n.Evidence {
				evidence += " " + strings.ToLower(e.Value)
			}
		}
	}
	keys := qdtKeySizeRE.FindAllString(evidence, -1)
	for _, k := range keys {
		k = strings.ToLower(k)
		if strings.Contains(k, "1024") {
			return base * 0.65
		}
		if strings.Contains(k, "2048") || strings.Contains(k, "128") {
			return base
		}
		if strings.Contains(k, "3072") || strings.Contains(k, "192") {
			return base * 1.25
		}
		if strings.Contains(k, "4096") || strings.Contains(k, "256") {
			return base * 1.55
		}
	}
	switch ruleID {
	case "aes128", "3des", "blowfish":
		return base * 1.4
	case "tls12", "x509":
		return base * 1.1
	}
	return base
}

func leadTimeYears(cost float64) float64 {
	switch {
	case cost >= 25:
		return 3
	case cost >= 15:
		return 2
	case cost >= 8:
		return 1
	default:
		return 0.5
	}
}

func qdtRisk(at, decryptBy, spread, severity, impact, exposure float64) float64 {
	z := (at - decryptBy) / spread
	p := 1 / (1 + math.Exp(-z))
	return round2(clamp(p*severity*impact*exposure, 0, 1))
}

func evidenceConfidence(refs []EvidenceRef) string {
	kinds := map[string]bool{}
	count := 0
	for _, r := range refs {
		if r.Kind == "" || r.Value == "" {
			continue
		}
		kinds[strings.ToLower(r.Kind)] = true
		count++
	}
	switch {
	case count >= 2 && len(kinds) >= 2:
		return "high"
	case count >= 1:
		return "medium"
	default:
		return "low"
	}
}

func lookupQDTText(values map[string]string, ruleID string, assetIDs []int64, fallback string) string {
	if v, ok := values[ruleID]; ok && strings.TrimSpace(v) != "" {
		return v
	}
	for _, id := range assetIDs {
		if v, ok := values[strconv.FormatInt(id, 10)]; ok && strings.TrimSpace(v) != "" {
			return v
		}
	}
	return fallback
}

func lookupQDTBool(values map[string]bool, ruleID string, assetIDs []int64, fallback bool) bool {
	if v, ok := values[ruleID]; ok {
		return v
	}
	for _, id := range assetIDs {
		if v, ok := values[strconv.FormatInt(id, 10)]; ok {
			return v
		}
	}
	return fallback
}

func qdtExposureStatus(endYear, threatYear float64) string {
	delta := endYear - threatYear
	switch {
	case delta > 0:
		return "yes"
	case delta >= -1:
		return "borderline"
	default:
		return "no"
	}
}

func priorityScore(risk float64, severity, confidence, exposure string) float64 {
	confidenceWeight := 0.3
	switch confidence {
	case "high":
		confidenceWeight = 1
	case "medium":
		confidenceWeight = 0.6
	}
	score := 0.6*risk + 0.25*severityWeight(severity) + 0.15*confidenceWeight
	if exposure == "no" {
		score *= 0.5
	}
	return clamp(score, 0, 1)
}

func migrationWave(score float64, exposure string) int {
	if exposure == "no" {
		return 4
	}
	switch {
	case score >= 0.75:
		return 1
	case score >= 0.55:
		return 2
	case score >= 0.35:
		return 3
	default:
		return 4
	}
}

func severityWeight(s string) float64 {
	switch strings.ToLower(s) {
	case "critical":
		return 1
	case "high":
		return 0.75
	case "medium":
		return 0.45
	case "low":
		return 0.25
	}
	return 0.5
}

func impactWeight(s string) float64 {
	switch strings.ToLower(s) {
	case "shor":
		return 1
	case "grover":
		return 0.72
	case "protocol":
		return 0.65
	case "none-hash":
		return 0.45
	}
	return 0.6
}

func exposureWeight(refs []EvidenceRef) float64 {
	for _, r := range refs {
		if r.Kind == "target" || r.Kind == "traffic" || r.Kind == "source" {
			return 1.15
		}
	}
	return 0.9
}

func graphIDOrZero(g *Graph) int64 {
	if g == nil {
		return 0
	}
	return g.ID
}

func graphTaskOrZero(g *Graph, run *RunResult) int64 {
	if g != nil && g.TaskID > 0 {
		return g.TaskID
	}
	if run != nil {
		return run.TaskID
	}
	return 0
}

func runIDOrZero(run *RunResult) int64 {
	if run == nil {
		return 0
	}
	return run.ID
}

func QDTMarkdown(q *QDTRun, g *Graph) string {
	var b strings.Builder
	b.WriteString("# QUARTEX-QDT Crypto Decryption Twin\n\n")
	fmt.Fprintf(&b, "Generated: %s\n\n", time.Now().UTC().Format(time.RFC3339))
	if q == nil {
		b.WriteString("No QDT run was supplied.\n")
		return b.String()
	}
	fmt.Fprintf(&b, "Task: %d | Graph: %d | QRT run: %d | Expected CRQC year: %.0f\n\n",
		q.TaskID, q.GraphID, q.QRTRunID, q.Summary["expected_crqc_year"])
	b.WriteString("## Scenario horizon\n\n")
	b.WriteString("| Scenario | Year | Confidence | Note |\n|---|---|---|---|\n")
	for _, h := range q.Horizons {
		fmt.Fprintf(&b, "| %s | %d | %.0f%% | %s |\n", escapeCell(h.Label), h.Year, h.Confidence*100, escapeCell(h.Note))
	}
	b.WriteString("\n")
	b.WriteString("## Crypto half-life and migration windows\n\n")
	b.WriteString("| Primitive | Half-life (y) | Deadline | Exposure | Wave | Owner | Confidence | Priority | Risk at retention | Replacement |\n")
	b.WriteString("|---|---:|---:|---|---:|---|---|---:|---:|---|\n")
	for _, e := range q.Entries {
		fmt.Fprintf(&b, "| %s | %.1f | %.0f | %s | %d | %s | %s | %.2f | %.2f | %s |\n",
			escapeCell(e.Algorithm), e.CryptoHalfLifeYears, e.MigrationDeadlineYear,
			e.ExposureStatus, e.MigrationWave, escapeCell(e.Owner), e.EvidenceConfidence,
			e.PriorityScore, e.RiskAtRetention, escapeCell(e.Replacement))
	}
	b.WriteString("\n")
	b.WriteString("## Prioritized timeline\n\n")
	for _, e := range q.Entries {
		fmt.Fprintf(&b, "- **%s** (%s): %s. Retention %.1fy, deadline %.0f, risk %.2f. Migrate to %s. Evidence: %s.\n",
			e.Algorithm, e.RuleID, e.WindowStatus, e.RetentionYears, e.MigrationDeadlineYear,
			e.RiskAtRetention, e.Replacement, formatRefs(e.Evidence))
		if len(e.NIST) > 0 {
			fmt.Fprintf(&b, "  - NIST: %s\n", escapeCell(strings.Join(e.NIST, " · ")))
		}
	}
	b.WriteString("\n")
	b.WriteString("## Model notes\n\n")
	b.WriteString("- Horizon years are configurable planning scenarios, not a prediction date.\n")
	b.WriteString("- Half-life is derived from severity, quantum impact, key size and historical exposure.\n")
	b.WriteString("- Deadline = expected decrypt year minus migration lead time; `outlived` means data retention ends before decryptability.\n")
	b.WriteString("- Exposure follows the QER temporal rule: confidentiality lifetime + migration duration versus the threat horizon.\n")
	b.WriteString("- Priority combines retention risk, criticality and evidence confidence; Migration wave 1-4 follows the exposure register.\n")
	b.WriteString("- This report is an analyst aid and must not replace NIST/agency migration guidance.\n\n")
	if g != nil {
		fmt.Fprintf(&b, "Source graph: %d nodes / %d edges, score %.0f/100.\n", len(g.Nodes), len(g.Edges), g.Summary.Score)
	}
	return b.String()
}

func (c Candidate) NISTString() string {
	if len(c.NIST) == 0 {
		return ""
	}
	return strings.Join(c.NIST, " · ")
}
