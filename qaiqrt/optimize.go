package qaiqrt

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/qai"
)

func BuildCandidates(g *Graph, max int) []Candidate {
	if g == nil {
		return nil
	}
	byKey := make(map[string]*Node, len(g.Nodes))
	for k, n := range g.Nodes {
		byKey[k] = n
	}
	var out []Candidate
	for _, key := range sortedNodeKeys(g.Nodes) {
		n := g.Nodes[key]
		if n.Kind != NodeAlgorithm || len(n.PQC) == 0 {
			continue
		}
		assets := append([]int64(nil), n.AssetIDs...)
		for _, e := range g.Edges {
			if e.From == key && e.Rel == RelExposes {
				if a, ok := byKey[e.To]; ok && a.Kind == NodeAsset {
					assets = unionInt64(assets, a.AssetIDs)
				}
			}
		}
		evidence := append([]EvidenceRef(nil), n.Evidence...)
		for _, e := range g.Edges {
			if e.To == key && e.Rel == RelUses {
				if src, ok := byKey[e.From]; ok {
					evidence = appendUniqueRefs(evidence, src.Evidence)
				}
			}
		}
		primary := n.PQC[0]
		benefit := n.Score * (1 + 0.25*float64(maxInt(0, len(assets)-1)))
		cost := replacementCost(primary.Replacement) * (1 + 0.15*float64(maxInt(0, len(assets)-1)))
		score := (benefit - cost) / (cost + 1)
		keyID := "candidate:" + n.Key
		title := fmt.Sprintf("Migrate %s on %s", primary.Algorithm, assetLabel(assets))
		summary := fmt.Sprintf("Rotate or replace %s with %s. Captured evidence: %d reference(s); quantum impact: %s.",
			primary.Algorithm, primary.Replacement, len(evidence), primary.QuantumImpact)
		intent := fmt.Sprintf("Verify and migrate %s to %s on %s, using the captured crypto evidence as source facts and keeping changes inside the authorized scope.",
			primary.Algorithm, primary.Replacement, assetLabel(assets))
		out = append(out, Candidate{
			Key: keyID, Title: title, Summary: summary,
			Benefit: round2(benefit), Cost: round2(cost), Score: round2(score),
			AssetIDs: assets, AlgorithmIDs: []string{n.Key}, Evidence: evidence,
			Intent: intent, NIST: nistMapping(primary), Priority: int(clamp(float64(int(score/10)+5), 1, 10)),
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Key < out[j].Key
	})
	if max > 0 && len(out) > max {
		out = out[:max]
	}
	return out
}

func BuildQUBO(cands []Candidate, penalty float64) map[string]any {
	if penalty <= 0 {
		penalty = 12
	}
	q := map[string]float64{}
	for i, c := range cands {
		q[fmt.Sprintf("%d,%d", i, i)] = round2(c.Cost - c.Benefit)
	}
	for i := 0; i < len(cands); i++ {
		for j := i + 1; j < len(cands); j++ {
			overlap := sharedAssetCount(cands[i].AssetIDs, cands[j].AssetIDs)
			if overlap == 0 && len(cands[i].AssetIDs) == 0 && len(cands[j].AssetIDs) == 0 {
				overlap = 1
			}
			if overlap > 0 {
				q[fmt.Sprintf("%d,%d", i, j)] = round2(penalty * float64(overlap))
			}
		}
	}
	keys := make([]string, len(cands))
	for i := range cands {
		keys[i] = cands[i].Key
	}
	return map[string]any{"Q": q, "offset": 0, "variables": len(cands), "candidate_keys": keys, "objective": "minimize"}
}

func BuildQAOA(n int, theta float64) string {
	if n <= 0 {
		return ""
	}
	if theta <= 0 {
		theta = 0.7853981633974483
	}
	var b strings.Builder
	b.WriteString("OPENQASM 3.0;\ninclude \"stdgates.inc\";\n")
	fmt.Fprintf(&b, "qubit[%d] q;\nbit[%d] c;\n", n, n)
	b.WriteString("h q;\n")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "rz(%.8f) q[%d];\n", theta, i)
	}
	for i := 0; i < n-1; i++ {
		fmt.Fprintf(&b, "cx q[%d], q[%d];\n", i, i+1)
	}
	if n > 2 {
		fmt.Fprintf(&b, "cx q[%d], q[0];\n", n-1)
	}
	b.WriteString("c = measure q;\n")
	return b.String()
}

// BuildQAOAFromQUBO encodes a real QUBO matrix Q into a p=1 QAOA OpenQASM 3.0
// circuit using Ising mapping x_i = (1 - Z_i)/2, emitting RZ single-qubit cost
// rotations, CNOT-RZ-CNOT ZZ entangling gates, and RX mixer rotations.
func BuildQAOAFromQUBO(qubo map[string]any, gamma, beta float64) string {
	if qubo == nil {
		return ""
	}
	if gamma <= 0 {
		gamma = 0.7853981633974483 // pi/4
	}
	if beta <= 0 {
		beta = 0.39269908169872414 // pi/8
	}
	n, _ := qubo["variables"].(int)
	qMap, _ := qubo["Q"].(map[string]float64)
	if len(qMap) == 0 && n <= 0 {
		return ""
	}
	type pair struct{ i, j int }
	quad := map[pair]float64{}
	diag := map[int]float64{}
	for key, w := range qMap {
		parts := strings.Split(strings.TrimSpace(key), ",")
		if len(parts) != 2 {
			continue
		}
		i, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		j, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil || i < 0 || j < 0 {
			continue
		}
		if i+1 > n {
			n = i + 1
		}
		if j+1 > n {
			n = j + 1
		}
		if i == j {
			diag[i] += w
		} else {
			if i > j {
				i, j = j, i
			}
			quad[pair{i, j}] += w
		}
	}
	if n <= 0 {
		return ""
	}

	h := make([]float64, n)
	for i := 0; i < n; i++ {
		h[i] = -0.5 * diag[i]
	}
	type coupling struct {
		i, j int
		w    float64
	}
	var edges []coupling
	for p, w := range quad {
		if w == 0 {
			continue
		}
		h[p.i] -= 0.25 * w
		h[p.j] -= 0.25 * w
		edges = append(edges, coupling{i: p.i, j: p.j, w: 0.25 * w})
	}
	sort.Slice(edges, func(a, b int) bool {
		if edges[a].i != edges[b].i {
			return edges[a].i < edges[b].i
		}
		return edges[a].j < edges[b].j
	})

	maxAbs := 1.0
	for _, v := range h {
		if math.Abs(v) > maxAbs {
			maxAbs = math.Abs(v)
		}
	}
	for _, e := range edges {
		if math.Abs(e.w) > maxAbs {
			maxAbs = math.Abs(e.w)
		}
	}

	var b strings.Builder
	b.WriteString("OPENQASM 3.0;\ninclude \"stdgates.inc\";\n")
	fmt.Fprintf(&b, "qubit[%d] q;\nbit[%d] c;\n", n, n)
	b.WriteString("h q;\n")
	for i, hi := range h {
		if math.Abs(hi) < 1e-9 {
			continue
		}
		fmt.Fprintf(&b, "rz(%.8f) q[%d];\n", 2*gamma*(hi/maxAbs), i)
	}
	for _, e := range edges {
		if math.Abs(e.w) < 1e-9 {
			continue
		}
		ang := 2 * gamma * (e.w / maxAbs)
		fmt.Fprintf(&b, "cx q[%d], q[%d];\n", e.i, e.j)
		fmt.Fprintf(&b, "rz(%.8f) q[%d];\n", ang, e.j)
		fmt.Fprintf(&b, "cx q[%d], q[%d];\n", e.i, e.j)
	}
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "rx(%.8f) q[%d];\n", 2*beta, i)
	}
	b.WriteString("c = measure q;\n")
	return b.String()
}

func (e *Engine) Optimize(ctx context.Context, g *Graph, opts OptimizeOptions) (*RunResult, error) {
	if g == nil {
		return nil, fmt.Errorf("graph is required")
	}
	if opts.Mode == "" {
		opts.Mode = "qubo"
	}
	opts.Mode = strings.ToLower(strings.TrimSpace(opts.Mode))
	switch opts.Mode {
	case "sa", "anneal", "simulated-annealing":
		opts.Mode = "sa"
	case "qubo", "qaoa":
	default:
		return nil, fmt.Errorf("unknown optimization mode %q (qubo|qaoa|sa)", opts.Mode)
	}
	cands := BuildCandidates(g, opts.MaxCandidates)
	res := &RunResult{
		GraphID: g.ID, TaskID: g.TaskID, Mode: opts.Mode,
		Candidates: cands, Score: map[string]float64{},
	}
	if len(cands) == 0 {
		res.Solver = "empty"
		res.Warning = "no quantum-relevant algorithm nodes were found; nothing to optimize"
		return res, nil
	}
	var (
		problem  any
		raw      json.RawMessage
		vendor   string
		backend  string
		solver   string
		warning  string
		selected []string
		saEnergy *float64
	)
	if opts.Mode == "sa" {
		qubo := BuildQUBO(cands, opts.Penalty)
		problem = qubo
		qMat, _ := qubo["Q"].(map[string]float64)
		bits, energy := SolveQUBOSimulatedAnnealing(qMat, len(cands), SAOptions{})
		for i, b := range bits {
			if b == 1 && i < len(cands) {
				selected = append(selected, cands[i].Key)
			}
		}
		if opts.Budget > 0 && len(selected) > opts.Budget {
			selected = trimSelectedByScore(selected, cands, opts.Budget)
		}
		solver = "local-sa-qubo"
		backend = "simulated-annealing"
		saEnergy = &energy
	} else if opts.Mode == "qaoa" {
		qubo := BuildQUBO(cands, opts.Penalty)
		program := BuildQAOAFromQUBO(qubo, 0, 0)
		problem = map[string]any{
			"program":    program,
			"candidates": candidateKeys(cands),
			"ansatz":     "qubo-qaoa-p1",
			"qubo":       qubo,
		}
		if e.QAI != nil {
			job, subErr := e.QAI.Submit(ctx, opts.Vendor, qai.Request{
				Kind: qai.JobCircuit, Program: program, Backend: opts.Backend,
				Shots: opts.Shots, Params: map[string]any{"qrt_graph_id": g.ID},
			})
			if subErr == nil {
				raw = job.Result
				vendor = string(job.Vendor)
				backend = opts.Backend
				solver = "qai-qaoa"
				result := qai.UnmarshalResult(job.Result)
				if result.State == qai.StateFailed {
					warning = "QAOA job failed: " + job.Error
					raw = nil
				} else {
					selected = parseSelection(result, cands)
				}
			} else {
				warning = "QAOA backend unavailable: " + subErr.Error()
			}
		} else {
			warning = "QUARTEX engine is not configured"
		}
	} else {
		qubo := BuildQUBO(cands, opts.Penalty)
		program, _ := json.Marshal(qubo)
		problem = qubo
		if e.QAI != nil {
			job, subErr := e.QAI.Submit(ctx, opts.Vendor, qai.Request{
				Kind: qai.JobQUBO, Program: string(program), Backend: opts.Backend,
				Shots: opts.Shots, Params: map[string]any{"qrt_graph_id": g.ID},
			})
			if subErr == nil {
				raw = job.Result
				vendor = string(job.Vendor)
				backend = opts.Backend
				solver = "qai-qubo"
				result := qai.UnmarshalResult(job.Result)
				if result.State == qai.StateFailed {
					warning = "QUBO job failed: " + job.Error
					raw = nil
				} else {
					selected = parseSelection(result, cands)
				}
			} else {
				warning = "QUBO backend unavailable: " + subErr.Error()
			}
		} else {
			warning = "QUARTEX engine is not configured"
		}
	}
	if len(selected) == 0 && opts.Mode != "sa" {
		selected = greedySelection(cands, opts.Budget)
		if solver == "" {
			solver = "local-greedy-qubo"
			backend = "deterministic"
		}
		if warning == "" {
			warning = "backend did not return a usable sample; used deterministic QUBO greedy fallback"
		} else {
			warning += "; used deterministic QUBO greedy fallback"
		}
	}
	if opts.Budget > 0 && len(selected) > opts.Budget {
		selected = selected[:opts.Budget]
	}
	wanted := map[string]bool{}
	for _, k := range selected {
		wanted[k] = true
	}
	for i := range res.Candidates {
		res.Candidates[i].Selected = wanted[res.Candidates[i].Key]
	}
	res.Selected = selected
	res.Problem, _ = json.Marshal(problem)
	res.Result = raw
	res.Vendor = vendor
	res.Backend = backend
	res.Solver = solver
	res.Warning = warning
	res.Score = scoreRun(res.Candidates)
	if saEnergy != nil {
		res.Score["qubo_energy"] = round2(*saEnergy)
	}
	return res, nil
}

func parseSelection(res qai.Result, cands []Candidate) []string {
	byKey := map[string]bool{}
	for _, c := range cands {
		byKey[c.Key] = true
	}
	if raw, ok := res.Values["selected"]; ok {
		if ids := parseStringList(raw, cands); len(ids) > 0 {
			return ids
		}
	}
	for _, field := range []string{"bitstring", "bits", "sample"} {
		if raw, ok := res.Values[field]; ok {
			if ids := parseBitString(fmt.Sprint(raw), cands); len(ids) > 0 {
				return ids
			}
		}
	}
	if len(res.Counts) > 0 {
		bestKey, bestCount := "", -1
		for k, v := range res.Counts {
			if v > bestCount {
				bestKey, bestCount = k, v
			}
		}
		for _, k := range []string{bestKey, strings.TrimSpace(bestKey)} {
			if ids := parseBitString(k, cands); len(ids) > 0 {
				return ids
			}
		}
	}
	return nil
}

func parseBitString(s string, cands []Candidate) []string {
	if s == "" {
		return nil
	}
	digits := strings.Map(func(r rune) rune {
		if r == '0' || r == '1' {
			return r
		}
		return -1
	}, s)
	if digits == "" {
		return nil
	}
	var out []string
	for i, r := range digits {
		if r == '1' && i < len(cands) {
			out = append(out, cands[i].Key)
		}
	}
	return out
}

func parseStringList(raw any, cands []Candidate) []string {
	var out []string
	switch v := raw.(type) {
	case []string:
		out = append(out, v...)
	case []any:
		for _, item := range v {
			s := fmt.Sprint(item)
			if n, err := strconv.Atoi(s); err == nil && n >= 0 && n < len(cands) {
				out = append(out, cands[n].Key)
			} else {
				out = append(out, s)
			}
		}
	case string:
		if ids := parseBitString(v, cands); len(ids) > 0 {
			return ids
		}
		out = append(out, v)
	}
	var valid []string
	seen := map[string]bool{}
	for _, k := range out {
		if byCandidateKey(cands, k) && !seen[k] {
			seen[k] = true
			valid = append(valid, k)
		}
	}
	return valid
}

func byCandidateKey(cands []Candidate, key string) bool {
	for _, c := range cands {
		if c.Key == key {
			return true
		}
	}
	return false
}

// SAOptions configures the local Simulated Annealing QUBO solver.
type SAOptions struct {
	Steps     int
	Restarts  int
	StartTemp float64
	EndTemp   float64
	Seed      int64
}

type quboTerm struct {
	j int
	w float64
}

// SolveQUBOSimulatedAnnealing minimizes x^T Q x over x in {0,1}^n using
// multi-start simulated annealing with geometric cooling and O(deg) delta updates.
func SolveQUBOSimulatedAnnealing(q map[string]float64, n int, opts SAOptions) ([]int, float64) {
	if n <= 0 {
		return nil, 0
	}
	diag := make([]float64, n)
	adj := make([][]quboTerm, n)
	maxCoeff := 1.0
	for k, w := range q {
		if w == 0 {
			continue
		}
		parts := strings.Split(k, ",")
		if len(parts) != 2 {
			continue
		}
		i, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		j, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil || i < 0 || i >= n || j < 0 || j >= n {
			continue
		}
		if math.Abs(w) > maxCoeff {
			maxCoeff = math.Abs(w)
		}
		if i == j {
			diag[i] += w
		} else {
			adj[i] = append(adj[i], quboTerm{j: j, w: w})
			adj[j] = append(adj[j], quboTerm{j: i, w: w})
		}
	}
	steps := opts.Steps
	if steps <= 0 {
		steps = maxInt(2000, n*250)
		if steps > 25000 {
			steps = 25000
		}
	}
	restarts := opts.Restarts
	if restarts <= 0 {
		restarts = 4
	}
	tStart := opts.StartTemp
	if tStart <= 0 {
		tStart = math.Max(10.0, maxCoeff*2)
	}
	tEnd := opts.EndTemp
	if tEnd <= 0 {
		tEnd = 0.01
	}
	seed := opts.Seed
	if seed == 0 {
		seed = 42
	}
	rng := rand.New(rand.NewPCG(uint64(seed), uint64(seed)^0x9e3779b97f4a7c15))
	cool := math.Pow(tEnd/tStart, 1.0/float64(steps))

	bestX := make([]int, n)
	bestE := math.Inf(1)
	x := make([]int, n)
	for r := 0; r < restarts; r++ {
		for i := 0; i < n; i++ {
			if r == 0 {
				x[i] = 0
			} else {
				x[i] = rng.IntN(2)
			}
		}
		energy := evalQUBOEnergy(diag, adj, x)
		if energy < bestE {
			bestE = energy
			copy(bestX, x)
		}
		temp := tStart
		for s := 0; s < steps; s++ {
			k := rng.IntN(n)
			sign := 1.0
			if x[k] == 1 {
				sign = -1.0
			}
			coupling := 0.0
			for _, term := range adj[k] {
				if x[term.j] == 1 {
					coupling += term.w
				}
			}
			delta := sign * (diag[k] + coupling)
			if delta <= 0 || rng.Float64() < math.Exp(-delta/temp) {
				x[k] ^= 1
				energy += delta
				if energy < bestE {
					bestE = energy
					copy(bestX, x)
				}
			}
			temp *= cool
		}
	}
	return bestX, bestE
}

func evalQUBOEnergy(diag []float64, adj [][]quboTerm, x []int) float64 {
	var e float64
	for i, xi := range x {
		if xi == 0 {
			continue
		}
		e += diag[i]
		for _, term := range adj[i] {
			if term.j > i && x[term.j] == 1 {
				e += term.w
			}
		}
	}
	return e
}

func trimSelectedByScore(selected []string, cands []Candidate, budget int) []string {
	byKey := make(map[string]float64, len(cands))
	for _, c := range cands {
		byKey[c.Key] = c.Score
	}
	out := append([]string(nil), selected...)
	sort.SliceStable(out, func(i, j int) bool {
		if byKey[out[i]] != byKey[out[j]] {
			return byKey[out[i]] > byKey[out[j]]
		}
		return out[i] < out[j]
	})
	if len(out) > budget {
		out = out[:budget]
	}
	return out
}

func greedySelection(cands []Candidate, budget int) []string {
	ordered := append([]Candidate(nil), cands...)
	sort.SliceStable(ordered, func(i, j int) bool {
		return ordered[i].Score > ordered[j].Score
	})
	var out []string
	for _, c := range ordered {
		if budget > 0 && len(out) >= budget {
			break
		}
		if c.Score > 0 {
			out = append(out, c.Key)
		}
	}
	return out
}

func scoreRun(cands []Candidate) map[string]float64 {
	var benefit, cost, selected float64
	for _, c := range cands {
		benefit += c.Benefit
		cost += c.Cost
		if c.Selected {
			selected++
		}
	}
	return map[string]float64{
		"benefit_total": round2(benefit),
		"cost_total":    round2(cost),
		"selected":      selected,
	}
}

func candidateKeys(cands []Candidate) []string {
	out := make([]string, len(cands))
	for i := range cands {
		out[i] = cands[i].Key
	}
	return out
}

func sharedAssetCount(a, b []int64) int {
	set := map[int64]bool{}
	for _, id := range a {
		set[id] = true
	}
	n := 0
	for _, id := range b {
		if set[id] {
			n++
		}
	}
	return n
}

func replacementCost(replacement string) float64 {
	r := strings.ToLower(replacement)
	switch {
	case strings.Contains(r, "ml-kem"), strings.Contains(r, "ml-dsa"), strings.Contains(r, "kyber"), strings.Contains(r, "dilithium"):
		return 28
	case strings.Contains(r, "tls 1.3"), strings.Contains(r, "hybrid"), strings.Contains(r, "ikev2"):
		return 22
	case strings.Contains(r, "aes-256"):
		return 8
	case strings.Contains(r, "sha-256"), strings.Contains(r, "sha-512"):
		return 6
	default:
		return 14
	}
}

func nistMapping(e PQCEntry) []string {
	switch e.ID {
	case "rsa", "ecdsa", "dh", "dsa", "x509", "ssh", "ike", "rs256", "tls12":
		return []string{"FIPS 203 (ML-KEM)", "FIPS 204 (ML-DSA)", "NIST SP 800-56Cr2", "NIST SP 800-208 (transition)"}
	case "sha1", "md5":
		return []string{"FIPS 180-4", "NIST SP 800-107r1"}
	case "aes128", "3des", "blowfish":
		return []string{"FIPS 197 (AES-256)", "NIST SP 800-38D"}
	default:
		return []string{"NIST PQC Migration Roadmap"}
	}
}

func assetLabel(ids []int64) string {
	if len(ids) == 0 {
		return "the observed target"
	}
	if len(ids) > 3 {
		return fmt.Sprintf("%d scoped assets", len(ids))
	}
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = fmt.Sprint(id)
	}
	return "asset " + strings.Join(parts, ", ")
}

func sortedNodeKeys(nodes map[string]*Node) []string {
	keys := make([]string, 0, len(nodes))
	for k := range nodes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}
