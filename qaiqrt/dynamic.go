package qaiqrt

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/qai"
)

type DynamicOptions struct {
	Mode            string              `json:"mode,omitempty"`
	Periods         int                 `json:"periods"`
	PeriodLabel     string              `json:"period_label"`
	BudgetPerPeriod float64             `json:"budget_per_period"`
	RiskGrowth      float64             `json:"risk_growth"`
	Discount        float64             `json:"discount"`
	Penalty         float64             `json:"penalty"`
	MaxCandidates   int                 `json:"max_candidates"`
	Vendor          string              `json:"vendor,omitempty"`
	Backend         string              `json:"backend,omitempty"`
	Shots           int                 `json:"shots,omitempty"`
	Precedence      map[string][]string `json:"precedence,omitempty"`
	WaveHints       map[string]int      `json:"wave_hints,omitempty"`
}

type DynamicEntry struct {
	CandidateKey string  `json:"candidate_key"`
	Title        string  `json:"title"`
	Period       int     `json:"period"`
	Cost         float64 `json:"cost"`
	Benefit      float64 `json:"benefit"`
	Value        float64 `json:"value"`
	WaveHint     int     `json:"wave_hint,omitempty"`
}

type DynamicRun struct {
	ID         int64               `json:"id"`
	GraphID    int64               `json:"graph_id"`
	QRTRunID   int64               `json:"qrt_run_id,omitempty"`
	QDTRunID   int64               `json:"qdt_run_id,omitempty"`
	TaskID     int64               `json:"task_id"`
	Options    DynamicOptions      `json:"options"`
	Periods    map[string][]string `json:"periods"`
	BudgetUsed map[string]float64  `json:"budget_used"`
	Entries    []DynamicEntry      `json:"entries"`
	Score      map[string]float64  `json:"score"`
	Solver     string              `json:"solver"`
	Vendor     string              `json:"vendor,omitempty"`
	Backend    string              `json:"backend,omitempty"`
	Warning    string              `json:"warning,omitempty"`
	Problem    json.RawMessage     `json:"problem,omitempty"`
	Result     json.RawMessage     `json:"result,omitempty"`
	CreatedAt  string              `json:"created_at"`
}

type DynamicSummary struct {
	ID        int64   `json:"id"`
	GraphID   int64   `json:"graph_id"`
	TaskID    int64   `json:"task_id"`
	Periods   int     `json:"periods"`
	Value     float64 `json:"value"`
	Solver    string  `json:"solver"`
	CreatedAt string  `json:"created_at"`
}

type DynamicPlan struct {
	Periods map[string][]string
	Value   float64
}

func normalizeDynamicOptions(opts DynamicOptions) DynamicOptions {
	if opts.Periods <= 0 {
		opts.Periods = 4
	}
	if opts.Periods > 12 {
		opts.Periods = 12
	}
	if opts.PeriodLabel == "" {
		opts.PeriodLabel = "period"
	}
	if opts.RiskGrowth <= 0 {
		opts.RiskGrowth = 0.12
	}
	if opts.Discount < 0 {
		opts.Discount = 0
	}
	if opts.Penalty <= 0 {
		opts.Penalty = 12
	}
	return opts
}

func periodKey(t int) string {
	return "p" + strconv.Itoa(t+1)
}

func dynamicBenefit(c Candidate, t int, opts DynamicOptions, waveHint int) float64 {
	b := c.Benefit * (1 + opts.RiskGrowth*float64(t)) / (1 + opts.Discount*float64(t))
	if waveHint == t+1 {
		b += c.Benefit * 0.15
	}
	return round2(b)
}

func dynamicWaveHints(qdt *QDTRun) map[string]int {
	out := map[string]int{}
	if qdt == nil {
		return out
	}
	for _, e := range qdt.Entries {
		nodeKey := strings.TrimPrefix(e.Key, "qer:")
		out["candidate:"+nodeKey] = e.MigrationWave
	}
	return out
}

func BuildDynamicQUBO(cands []Candidate, opts DynamicOptions) map[string]any {
	opts = normalizeDynamicOptions(opts)
	q := map[string]float64{}
	var variables []string
	index := map[string]int{}
	addVar := func(name string) int {
		if idx, ok := index[name]; ok {
			return idx
		}
		idx := len(variables)
		variables = append(variables, name)
		index[name] = idx
		return idx
	}
	addDiag := func(name string, v float64) {
		idx := addVar(name)
		key := fmt.Sprintf("%d,%d", idx, idx)
		q[key] = round2(q[key] + v)
	}
	addQuad := func(a, b string, v float64) {
		ia, ib := addVar(a), addVar(b)
		if ia > ib {
			ia, ib = ib, ia
		}
		key := fmt.Sprintf("%d,%d", ia, ib)
		q[key] = round2(q[key] + v)
	}
	hints := opts.WaveHints
	budgetUnits := int(math.Round(opts.BudgetPerPeriod))
	costUnits := make([]int, len(cands))
	for i, c := range cands {
		costUnits[i] = int(math.Ceil(c.Cost))
		if costUnits[i] < 1 {
			costUnits[i] = 1
		}
	}
	for i, c := range cands {
		for t := 0; t < opts.Periods; t++ {
			name := fmt.Sprintf("%d:%d", i, t)
			addDiag(name, c.Cost-dynamicBenefit(c, t, opts, hints[c.Key]))
		}
	}
	for i := range cands {
		for t := 0; t < opts.Periods; t++ {
			addDiag(fmt.Sprintf("%d:%d", i, t), -opts.Penalty)
		}
		for t := 0; t < opts.Periods; t++ {
			for u := t + 1; u < opts.Periods; u++ {
				addQuad(fmt.Sprintf("%d:%d", i, t), fmt.Sprintf("%d:%d", i, u), 2*opts.Penalty)
			}
		}
	}
	if budgetUnits > 0 {
		for t := 0; t < opts.Periods; t++ {
			var row []string
			for w := 1; w <= budgetUnits; w <<= 1 {
				name := fmt.Sprintf("s:%d:%d", t, w)
				row = append(row, name)
				addDiag(name, opts.Penalty*float64(w*w)-2*opts.Penalty*float64(budgetUnits)*float64(w))
				for i := range cands {
					addQuad(fmt.Sprintf("%d:%d", i, t), name, 2*opts.Penalty*float64(costUnits[i])*float64(w))
				}
				for _, other := range row[:len(row)-1] {
					ow, _ := strconv.Atoi(strings.TrimPrefix(other, fmt.Sprintf("s:%d:", t)))
					addQuad(name, other, 2*opts.Penalty*float64(w)*float64(ow))
				}
			}
		}
		for t := 0; t < opts.Periods; t++ {
			for i := range cands {
				addDiag(fmt.Sprintf("%d:%d", i, t), opts.Penalty*float64(costUnits[i]*costUnits[i])-2*opts.Penalty*float64(budgetUnits)*float64(costUnits[i]))
				for j := i + 1; j < len(cands); j++ {
					addQuad(fmt.Sprintf("%d:%d", i, t), fmt.Sprintf("%d:%d", j, t), 2*opts.Penalty*float64(costUnits[i])*float64(costUnits[j]))
				}
			}
		}
	}
	keyIndex := map[string]int{}
	for i, c := range cands {
		keyIndex[c.Key] = i
	}
	for key, before := range opts.Precedence {
		i, ok := keyIndex[key]
		if !ok {
			continue
		}
		for _, req := range before {
			j, ok := keyIndex[req]
			if !ok {
				continue
			}
			for t := 0; t < opts.Periods; t++ {
				for u := t + 1; u < opts.Periods; u++ {
					addQuad(fmt.Sprintf("%d:%d", i, t), fmt.Sprintf("%d:%d", j, u), opts.Penalty)
				}
			}
		}
	}
	return map[string]any{
		"Q":              q,
		"offset":         0,
		"variables":      len(variables),
		"variable_names": variables,
		"candidate_keys": candidateKeys(cands),
		"periods":        opts.Periods,
		"budget":         opts.BudgetPerPeriod,
		"objective":      "minimize",
	}
}

func parseDynamicVariables(res qai.Result, variables []string) []string {
	valid := map[string]bool{}
	for _, v := range variables {
		valid[v] = true
	}
	var out []string
	if raw, ok := res.Values["selected"]; ok {
		switch v := raw.(type) {
		case []string:
			out = append(out, v...)
		case []any:
			for _, item := range v {
				s := fmt.Sprint(item)
				if n, err := strconv.Atoi(s); err == nil && n >= 0 && n < len(variables) {
					out = append(out, variables[n])
				} else {
					out = append(out, s)
				}
			}
		case string:
			if bits := parseVariableBits(v, variables); len(bits) > 0 {
				out = append(out, bits...)
			} else {
				out = append(out, v)
			}
		}
	}
	if len(out) == 0 {
		for _, field := range []string{"bitstring", "bits", "sample"} {
			if raw, ok := res.Values[field]; ok {
				out = parseVariableBits(fmt.Sprint(raw), variables)
				if len(out) > 0 {
					break
				}
			}
		}
	}
	if len(out) == 0 && len(res.Counts) > 0 {
		best, count := "", -1
		for k, v := range res.Counts {
			if v > count {
				best, count = k, v
			}
		}
		out = parseVariableBits(best, variables)
	}
	var checked []string
	seen := map[string]bool{}
	for _, v := range out {
		if valid[v] && !seen[v] {
			seen[v] = true
			checked = append(checked, v)
		}
	}
	return checked
}

func parseVariableBits(s string, variables []string) []string {
	bits := strings.Map(func(r rune) rune {
		if r == '0' || r == '1' {
			return r
		}
		return -1
	}, s)
	if bits == "" {
		return nil
	}
	var out []string
	for i, r := range bits {
		if r == '1' && i < len(variables) {
			out = append(out, variables[i])
		}
	}
	return out
}

func decodeDynamicPlan(selected []string, cands []Candidate, opts DynamicOptions) DynamicPlan {
	plans := map[string][]string{}
	best := map[string]int{}
	for _, v := range selected {
		if strings.HasPrefix(v, "s:") {
			continue
		}
		parts := strings.Split(v, ":")
		if len(parts) != 2 {
			continue
		}
		i, err1 := strconv.Atoi(parts[0])
		t, err2 := strconv.Atoi(parts[1])
		if err1 != nil || err2 != nil || i < 0 || i >= len(cands) || t < 0 || t >= opts.Periods {
			continue
		}
		if _, ok := best[cands[i].Key]; !ok || t < best[cands[i].Key] {
			best[cands[i].Key] = t
		}
	}
	if len(best) == 0 {
		return DynamicPlan{Periods: map[string][]string{}}
	}
	for _, c := range cands {
		if t, ok := best[c.Key]; ok {
			plans[periodKey(t)] = append(plans[periodKey(t)], c.Key)
		}
	}
	return DynamicPlan{Periods: plans}
}

func saDynamicPlan(variables []string, bits []int, cands []Candidate, opts DynamicOptions) DynamicPlan {
	var active []string
	for i, b := range bits {
		if b == 1 && i < len(variables) {
			active = append(active, variables[i])
		}
	}
	preferred := map[string]int{}
	for _, v := range active {
		if strings.HasPrefix(v, "s:") {
			continue
		}
		parts := strings.Split(v, ":")
		if len(parts) != 2 {
			continue
		}
		ci, err1 := strconv.Atoi(parts[0])
		t, err2 := strconv.Atoi(parts[1])
		if err1 != nil || err2 != nil || ci < 0 || ci >= len(cands) || t < 0 || t >= opts.Periods {
			continue
		}
		key := cands[ci].Key
		if prev, ok := preferred[key]; !ok || t < prev {
			preferred[key] = t
		}
	}
	plans := map[string][]string{}
	remaining := append([]Candidate(nil), cands...)
	assigned := map[string]bool{}
	budget := int(math.Round(opts.BudgetPerPeriod))
	hints := opts.WaveHints
	prereq := opts.Precedence
	for t := 0; t < opts.Periods && len(remaining) > 0; t++ {
		ordered := append([]Candidate(nil), remaining...)
		sort.SliceStable(ordered, func(i, j int) bool {
			pi, oki := preferred[ordered[i].Key]
			pj, okj := preferred[ordered[j].Key]
			di := oki && pi <= t
			dj := okj && pj <= t
			if di != dj {
				return di
			}
			vi := dynamicBenefit(ordered[i], t, opts, hints[ordered[i].Key]) - ordered[i].Cost
			vj := dynamicBenefit(ordered[j], t, opts, hints[ordered[j].Key]) - ordered[j].Cost
			if vi != vj {
				return vi > vj
			}
			return ordered[i].Key < ordered[j].Key
		})
		spent := 0
		var next []Candidate
		for _, c := range ordered {
			ready := true
			for _, req := range prereq[c.Key] {
				if !assigned[req] {
					ready = false
					break
				}
			}
			cost := int(math.Ceil(c.Cost))
			if cost < 1 {
				cost = 1
			}
			if !ready || (budget > 0 && spent+cost > budget) {
				next = append(next, c)
				continue
			}
			plans[periodKey(t)] = append(plans[periodKey(t)], c.Key)
			assigned[c.Key] = true
			spent += cost
		}
		remaining = next
	}
	for _, c := range remaining {
		plans[periodKey(opts.Periods-1)] = append(plans[periodKey(opts.Periods-1)], c.Key)
	}
	return DynamicPlan{Periods: plans}
}

func greedyDynamicPlan(cands []Candidate, opts DynamicOptions) DynamicPlan {
	plans := map[string][]string{}
	remaining := append([]Candidate(nil), cands...)
	assigned := map[string]bool{}
	budget := int(math.Round(opts.BudgetPerPeriod))
	hints := opts.WaveHints
	prereq := opts.Precedence
	for t := 0; t < opts.Periods && len(remaining) > 0; t++ {
		ordered := append([]Candidate(nil), remaining...)
		sort.SliceStable(ordered, func(i, j int) bool {
			vi := dynamicBenefit(ordered[i], t, opts, hints[ordered[i].Key]) - ordered[i].Cost
			vj := dynamicBenefit(ordered[j], t, opts, hints[ordered[j].Key]) - ordered[j].Cost
			if vi != vj {
				return vi > vj
			}
			return ordered[i].Key < ordered[j].Key
		})
		spent := 0
		var next []Candidate
		for _, c := range ordered {
			ready := true
			for _, req := range prereq[c.Key] {
				if !assigned[req] {
					ready = false
					break
				}
			}
			cost := int(math.Ceil(c.Cost))
			if cost < 1 {
				cost = 1
			}
			if !ready || (budget > 0 && spent+cost > budget) {
				next = append(next, c)
				continue
			}
			plans[periodKey(t)] = append(plans[periodKey(t)], c.Key)
			assigned[c.Key] = true
			spent += cost
		}
		remaining = next
	}
	for _, c := range remaining {
		plans[periodKey(opts.Periods-1)] = append(plans[periodKey(opts.Periods-1)], c.Key)
	}
	return DynamicPlan{Periods: plans}
}

func (e *Engine) OptimizeDynamic(ctx context.Context, g *Graph, run *RunResult, qdt *QDTRun, opts DynamicOptions) (*DynamicRun, error) {
	if g == nil {
		return nil, fmt.Errorf("graph is required")
	}
	opts = normalizeDynamicOptions(opts)
	cands := []Candidate(nil)
	if run != nil {
		cands = append(cands, run.Candidates...)
	}
	if len(cands) == 0 {
		cands = BuildCandidates(g, opts.MaxCandidates)
	}
	opts.WaveHints = dynamicWaveHints(qdt)
	res := &DynamicRun{
		GraphID: g.ID, QRTRunID: qrtRunIDOrDefault(run), QDTRunID: qdtIDOrDefault(qdt),
		TaskID: g.TaskID, Options: opts, Periods: map[string][]string{},
		BudgetUsed: map[string]float64{}, Score: map[string]float64{},
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if len(cands) == 0 {
		res.Solver = "empty"
		res.Warning = "no QRT candidates available; nothing to schedule"
		return e.saveDynamic(res)
	}
	problem := BuildDynamicQUBO(cands, opts)
	res.Problem, _ = json.Marshal(problem)
	var plan DynamicPlan
	var warning string
	var saEnergy *float64
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "sa" || mode == "anneal" || mode == "simulated-annealing" {
		opts.Mode = "sa"
		res.Options.Mode = "sa"
		vars := variableNames(problem)
		qMat, _ := problem["Q"].(map[string]float64)
		bits, energy := SolveQUBOSimulatedAnnealing(qMat, len(vars), SAOptions{})
		plan = saDynamicPlan(vars, bits, cands, opts)
		res.Solver = "local-sa-dynamic"
		res.Backend = "simulated-annealing"
		saEnergy = &energy
	} else if e.QAI != nil {
		program, _ := json.Marshal(problem)
		job, err := e.QAI.Submit(ctx, opts.Vendor, qai.Request{
			Kind: qai.JobQUBO, Program: string(program), Backend: opts.Backend,
			Shots: opts.Shots, Params: map[string]any{
				"qrt_graph_id": g.ID, "qrt_run_id": res.QRTRunID, "dynamic": true,
			},
		})
		if err == nil {
			res.Vendor = string(job.Vendor)
			res.Backend = opts.Backend
			res.Solver = "qai-dynamic-qubo"
			qres := qai.UnmarshalResult(job.Result)
			res.Result = job.Result
			if qres.State == qai.StateFailed {
				warning = "dynamic QUBO job failed: " + job.Error
				res.Result = nil
			} else {
				plan = decodeDynamicPlan(parseDynamicVariables(qres, variableNames(problem)), cands, opts)
			}
		} else {
			warning = "dynamic QUBO backend unavailable: " + err.Error()
		}
	} else {
		warning = "QUARTEX engine is not configured"
	}
	if len(plan.Periods) == 0 {
		plan = greedyDynamicPlan(cands, opts)
		res.Solver = "local-greedy-dynamic"
		res.Backend = "deterministic"
		if warning == "" {
			warning = "backend did not return a usable schedule; used deterministic rolling greedy"
		} else {
			warning += "; used deterministic rolling greedy"
		}
	}
	res.Warning = warning
	byKey := map[string]Candidate{}
	for _, c := range cands {
		byKey[c.Key] = c
	}
	for t := 0; t < opts.Periods; t++ {
		key := periodKey(t)
		for _, ckey := range plan.Periods[key] {
			c, ok := byKey[ckey]
			if !ok {
				continue
			}
			benefit := dynamicBenefit(c, t, opts, opts.WaveHints[ckey])
			res.Entries = append(res.Entries, DynamicEntry{
				CandidateKey: ckey, Title: c.Title, Period: t + 1, Cost: c.Cost,
				Benefit: benefit, Value: round2(benefit - c.Cost), WaveHint: opts.WaveHints[ckey],
			})
			res.BudgetUsed[key] = round2(res.BudgetUsed[key] + c.Cost)
		}
	}
	sort.SliceStable(res.Entries, func(i, j int) bool {
		if res.Entries[i].Period != res.Entries[j].Period {
			return res.Entries[i].Period < res.Entries[j].Period
		}
		return res.Entries[i].CandidateKey < res.Entries[j].CandidateKey
	})
	var value, remainingRisk float64
	for _, e := range res.Entries {
		value += e.Value
	}
	for _, c := range cands {
		if _, ok := planPeriodByKey(plan, c.Key); !ok {
			remainingRisk += c.Benefit
		}
	}
	res.Score = map[string]float64{
		"value":          round2(value),
		"migrated":       float64(len(res.Entries)),
		"remaining_risk": round2(remainingRisk),
		"periods":        float64(opts.Periods),
	}
	if saEnergy != nil {
		res.Score["qubo_energy"] = round2(*saEnergy)
	}
	res.Periods = plan.Periods
	return e.saveDynamic(res)
}

func planPeriodByKey(plan DynamicPlan, key string) (int, bool) {
	for p, keys := range plan.Periods {
		for _, k := range keys {
			if k == key {
				n, _ := strconv.Atoi(strings.TrimPrefix(p, "p"))
				return n, true
			}
		}
	}
	return 0, false
}

func variableNames(problem map[string]any) []string {
	raw, _ := problem["variable_names"].([]string)
	return raw
}

func qdtIDOrDefault(qdt *QDTRun) int64 {
	if qdt == nil {
		return 0
	}
	return qdt.ID
}

func qrtRunIDOrDefault(run *RunResult) int64 {
	if run == nil {
		return 0
	}
	return run.ID
}

func (e *Engine) saveDynamic(run *DynamicRun) (*DynamicRun, error) {
	if e.Store != nil {
		id, err := e.Store.SaveDynamicRun(run)
		if err != nil {
			return nil, err
		}
		run.ID = id
	}
	return run, nil
}

func DynamicMarkdown(run *DynamicRun) string {
	if run == nil {
		return "No dynamic plan available."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Dynamic migration plan\n\n")
	fmt.Fprintf(&b, "Solver: **%s** · periods: %d · value: %.2f · remaining risk: %.2f\n\n",
		run.Solver, run.Options.Periods, run.Score["value"], run.Score["remaining_risk"])
	if run.Warning != "" {
		fmt.Fprintf(&b, "> %s\n\n", run.Warning)
	}
	for t := 0; t < run.Options.Periods; t++ {
		key := periodKey(t)
		fmt.Fprintf(&b, "## %s %d\n", run.Options.PeriodLabel, t+1)
		keys := run.Periods[key]
		if len(keys) == 0 {
			b.WriteString("- none\n\n")
			continue
		}
		for _, k := range keys {
			for _, entry := range run.Entries {
				if entry.CandidateKey == k {
					fmt.Fprintf(&b, "- %s — cost %.2f, benefit %.2f, value %.2f\n", entry.Title, entry.Cost, entry.Benefit, entry.Value)
					break
				}
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}
