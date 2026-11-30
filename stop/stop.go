package stop

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

const (
	StatusShadow            = "shadow"
	LevelSolver             = "solver"
	LevelImprover           = "improver"
	OperatorReuseImprover   = "reuse_improver"
	OperatorAddVerification = "add_verification"
	OperatorNarrowSearch    = "narrow_search"
	OperatorRecordFeedback  = "record_feedback"
	VerdictImprovementReady = "improvement_ready"
	VerdictStalled          = "stalled"
	VerdictInsufficient     = "insufficient_history"
)

type Config struct {
	MaxRounds      int     `json:"max_rounds"`
	MaxPrograms    int     `json:"max_programs"`
	Elites         int     `json:"elites"`
	Offspring      int     `json:"offspring"`
	MinGain        float64 `json:"min_gain"`
	MaxPromptChars int     `json:"max_prompt_chars"`
}

type Program struct {
	ID         string    `json:"id"`
	Level      string    `json:"level"`
	Text       string    `json:"text"`
	Score      float64   `json:"score"`
	Generation int       `json:"generation"`
	Source     string    `json:"source,omitempty"`
	CreatedAt  time.Time `json:"created_at,omitempty"`
}

type Offspring struct {
	ID        string `json:"id"`
	ParentID  string `json:"parent_id"`
	Level     string `json:"level"`
	Operator  string `json:"operator"`
	Text      string `json:"text"`
	Directive string `json:"directive"`
	Rationale string `json:"rationale"`
}

type Report struct {
	ID                int64       `json:"id,omitempty"`
	RunID             string      `json:"run_id,omitempty"`
	Config            Config      `json:"config"`
	Task              string      `json:"task"`
	Utility           string      `json:"utility,omitempty"`
	Status            string      `json:"status"`
	Verdict           string      `json:"verdict"`
	BestSolverID      string      `json:"best_solver_id"`
	BestSolverScore   float64     `json:"best_solver_score"`
	BestImproverID    string      `json:"best_improver_id"`
	BestImproverScore float64     `json:"best_improver_score"`
	LastSolverGain    float64     `json:"last_solver_gain"`
	LastImproverGain  float64     `json:"last_improver_gain"`
	ImprovementPrompt string      `json:"improvement_prompt"`
	Offspring         []Offspring `json:"offspring"`
	Programs          []Program   `json:"programs"`
	Signals           []string    `json:"signals"`
	CreatedAt         time.Time   `json:"created_at"`
}

func DefaultConfig() Config {
	return Config{
		MaxRounds:      8,
		MaxPrograms:    800,
		Elites:         2,
		Offspring:      4,
		MinGain:        0.01,
		MaxPromptChars: 4000,
	}
}

func (c Config) Validate() error {
	if c.MaxRounds < 1 || c.MaxRounds > 1000 {
		return fmt.Errorf("max_rounds must be 1..1000")
	}
	if c.MaxPrograms < 1 || c.MaxPrograms > 20000 {
		return fmt.Errorf("max_programs must be 1..20000")
	}
	if c.Elites < 1 || c.Elites > 16 {
		return fmt.Errorf("elites must be 1..16")
	}
	if c.Offspring < 1 || c.Offspring > 32 {
		return fmt.Errorf("offspring must be 1..32")
	}
	if c.MinGain < 0 || c.MinGain > 1 {
		return fmt.Errorf("min_gain must be 0..1")
	}
	if c.MaxPromptChars < 200 || c.MaxPromptChars > 100000 {
		return fmt.Errorf("max_prompt_chars must be 200..100000")
	}
	return nil
}

func ValidLevel(level string) bool {
	return level == LevelSolver || level == LevelImprover
}

func ValidOperator(operator string) bool {
	switch operator {
	case OperatorReuseImprover, OperatorAddVerification, OperatorNarrowSearch, OperatorRecordFeedback:
		return true
	default:
		return false
	}
}

func Improve(cfg Config, task, utility string, programs []Program) (Report, error) {
	if err := cfg.Validate(); err != nil {
		return Report{}, err
	}
	if sanitize(task) == "" {
		return Report{}, fmt.Errorf("task is required")
	}
	if len(programs) > cfg.MaxPrograms {
		return Report{}, fmt.Errorf("program count %d exceeds max_programs %d", len(programs), cfg.MaxPrograms)
	}
	cleaned, err := cleanPrograms(programs, cfg)
	if err != nil {
		return Report{}, err
	}
	solvers := ranked(cleaned, LevelSolver)
	improvers := ranked(cleaned, LevelImprover)
	nextGeneration := 1
	for _, item := range cleaned {
		if item.Generation >= nextGeneration {
			nextGeneration = item.Generation + 1
		}
	}
	solverGain := gainBetweenGenerations(solvers)
	improverGain := gainBetweenGenerations(improvers)
	report := Report{
		Config:           cfg,
		Task:             sanitize(task),
		Utility:          sanitize(utility),
		Status:           StatusShadow,
		Verdict:          VerdictInsufficient,
		LastSolverGain:   round(solverGain, 4),
		LastImproverGain: round(improverGain, 4),
		ImprovementPrompt: truncate(buildImprovementPrompt(cfg, task, utility, solvers,
			improvers), cfg.MaxPromptChars),
		Programs: cleaned,
		Signals: []string{
			fmt.Sprintf("solver_population=%d", len(solvers)),
			fmt.Sprintf("improver_population=%d", len(improvers)),
			fmt.Sprintf("solver_gain=%.4f", solverGain),
			fmt.Sprintf("improver_gain=%.4f", improverGain),
		},
		CreatedAt: time.Now().UTC(),
	}
	if len(solvers) > 0 {
		report.BestSolverID = solvers[0].ID
		report.BestSolverScore = round(solvers[0].Score, 4)
	}
	if len(improvers) > 0 {
		report.BestImproverID = improvers[0].ID
		report.BestImproverScore = round(improvers[0].Score, 4)
	}
	if len(solvers) == 0 || len(improvers) == 0 {
		report.Signals = append(report.Signals, "both solver and improver populations are required")
		return report, nil
	}
	if generationSpread(solvers) >= 2 && generationSpread(improvers) >= 2 &&
		math.Max(solverGain, improverGain) < cfg.MinGain {
		report.Verdict = VerdictStalled
		report.Signals = append(report.Signals, fmt.Sprintf("gains below min_gain %.4f", cfg.MinGain))
		return report, nil
	}
	offspring, err := improveOffspring(cfg, task, utility, solvers, improvers, nextGeneration)
	if err != nil {
		return Report{}, err
	}
	if len(cleaned)+len(offspring) > cfg.MaxPrograms {
		return Report{}, fmt.Errorf("offspring would exceed max_programs %d", cfg.MaxPrograms)
	}
	report.Verdict = VerdictImprovementReady
	report.Offspring = offspring
	report.Signals = append(report.Signals, fmt.Sprintf("offspring=%d", len(offspring)))
	return report, nil
}

func cleanPrograms(programs []Program, cfg Config) ([]Program, error) {
	cleaned := make([]Program, 0, len(programs))
	seen := make(map[string]bool, len(programs))
	for _, item := range programs {
		item.ID = sanitize(item.ID)
		item.Text = sanitize(item.Text)
		item.Source = sanitize(item.Source)
		item.Score = round(item.Score, 4)
		if item.ID == "" {
			return nil, fmt.Errorf("program has no id")
		}
		if seen[item.ID] {
			return nil, fmt.Errorf("duplicate program id %s", item.ID)
		}
		if !ValidLevel(item.Level) {
			return nil, fmt.Errorf("program %s has unsupported level %s", item.ID, item.Level)
		}
		if item.Text == "" {
			return nil, fmt.Errorf("program %s has no text", item.ID)
		}
		if item.Score < 0 || item.Score > 1 {
			return nil, fmt.Errorf("program %s score must be 0..1", item.ID)
		}
		if item.Generation < 0 || item.Generation > cfg.MaxRounds {
			return nil, fmt.Errorf("program %s generation must be 0..%d", item.ID, cfg.MaxRounds)
		}
		seen[item.ID] = true
		cleaned = append(cleaned, item)
	}
	return cleaned, nil
}

func ranked(programs []Program, level string) []Program {
	out := make([]Program, 0)
	for _, item := range programs {
		if item.Level == level {
			out = append(out, item)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if out[i].Generation != out[j].Generation {
			return out[i].Generation < out[j].Generation
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func generationSpread(programs []Program) int {
	seen := make(map[int]bool)
	for _, item := range programs {
		seen[item.Generation] = true
	}
	return len(seen)
}

func gainBetweenGenerations(programs []Program) float64 {
	if generationSpread(programs) < 2 {
		return 0
	}
	best := make(map[int]float64)
	for _, item := range programs {
		if score, ok := best[item.Generation]; !ok || item.Score > score {
			best[item.Generation] = item.Score
		}
	}
	generations := make([]int, 0, len(best))
	for generation := range best {
		generations = append(generations, generation)
	}
	sort.Ints(generations)
	return best[generations[len(generations)-1]] - best[generations[len(generations)-2]]
}

func elites(programs []Program, limit int) []Program {
	if limit > len(programs) {
		limit = len(programs)
	}
	return programs[:limit]
}

func buildImprovementPrompt(cfg Config, task, utility string, solvers, improvers []Program) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Task:\n%s\n", sanitize(task))
	if text := sanitize(utility); text != "" {
		fmt.Fprintf(&b, "Utility:\n%s\n", text)
	}
	if len(solvers) > 0 {
		fmt.Fprintf(&b, "\nBest solver: id=%s generation=%d score=%.4f\n%s\n",
			solvers[0].ID, solvers[0].Generation, solvers[0].Score, truncate(solvers[0].Text, 500))
	}
	if len(improvers) > 0 {
		fmt.Fprintf(&b, "\nBest improver: id=%s generation=%d score=%.4f\n%s\n",
			improvers[0].ID, improvers[0].Generation, improvers[0].Score, truncate(improvers[0].Text, 500))
	}
	b.WriteString("\nElite solvers:\n")
	for i, item := range elites(solvers, cfg.Elites) {
		fmt.Fprintf(&b, "%d. id=%s score=%.4f %s\n", i+1, item.ID, item.Score,
			truncate(item.Text, 240))
	}
	b.WriteString("\nElite improvers:\n")
	for i, item := range elites(improvers, cfg.Elites) {
		fmt.Fprintf(&b, "%d. id=%s score=%.4f %s\n", i+1, item.ID, item.Score,
			truncate(item.Text, 240))
	}
	b.WriteString("\nImprove solver programs with the best improver, then improve that improver itself.")
	return b.String()
}

func improveOffspring(cfg Config, task, utility string, solvers, improvers []Program, generation int) ([]Offspring, error) {
	solverOps := []string{OperatorReuseImprover, OperatorAddVerification, OperatorNarrowSearch, OperatorRecordFeedback}
	improverOps := []string{OperatorAddVerification, OperatorRecordFeedback, OperatorNarrowSearch, OperatorReuseImprover}
	solverParents := elites(solvers, cfg.Elites)
	improverParents := elites(improvers, cfg.Elites)
	bestImproverDirective := improvers[0].Text
	bestSolver := solvers[0]
	offspring := make([]Offspring, 0, cfg.Offspring*2)
	for i := 0; i < cfg.Offspring; i++ {
		parent := solverParents[i%len(solverParents)]
		operator := solverOps[i%len(solverOps)]
		directive := operatorDirective(operator)
		if operator == OperatorReuseImprover {
			directive = bestImproverDirective
		}
		offspring = append(offspring, Offspring{
			ID:        fmt.Sprintf("stop-s-g%d-%02d", generation, i+1),
			ParentID:  parent.ID,
			Level:     LevelSolver,
			Operator:  operator,
			Text:      mutateProgram(parent.Text, operator, directive, LevelSolver, task, utility, bestSolver),
			Directive: directive,
			Rationale: fmt.Sprintf("solver parent %s via %s", parent.ID, operator),
		})
	}
	for i := 0; i < cfg.Offspring; i++ {
		parent := improverParents[i%len(improverParents)]
		operator := improverOps[i%len(improverOps)]
		directive := improverDirective(operator)
		if operator == OperatorReuseImprover {
			directive = fmt.Sprintf("reuse solver %s with score %.4f", bestSolver.ID, bestSolver.Score)
		}
		offspring = append(offspring, Offspring{
			ID:        fmt.Sprintf("stop-i-g%d-%02d", generation, i+1),
			ParentID:  parent.ID,
			Level:     LevelImprover,
			Operator:  operator,
			Text:      mutateProgram(parent.Text, operator, directive, LevelImprover, task, utility, bestSolver),
			Directive: directive,
			Rationale: fmt.Sprintf("improver parent %s via %s", parent.ID, operator),
		})
	}
	return offspring, nil
}

func mutateProgram(text, operator, directive, level, task, utility string, bestSolver Program) string {
	var b strings.Builder
	b.WriteString(text)
	switch operator {
	case OperatorReuseImprover:
		fmt.Fprintf(&b, "\nApply improver directive: %s.", directive)
	case OperatorAddVerification:
		b.WriteString("\nVerify each candidate against the utility before returning it.")
	case OperatorNarrowSearch:
		b.WriteString("\nSearch one bounded improvement at a time and keep the best observed score.")
	case OperatorRecordFeedback:
		b.WriteString("\nRecord which feedback changed the candidate and why.")
	}
	if level == LevelImprover {
		fmt.Fprintf(&b, "\nUpdate the improver itself so later solver offspring inherit this change from %s.", bestSolver.ID)
	}
	fmt.Fprintf(&b, "\nUtility: %s. Task: %s.", truncate(utility, 160), truncate(task, 240))
	return truncate(b.String(), 5000)
}

func operatorDirective(operator string) string {
	switch operator {
	case OperatorAddVerification:
		return "add utility verification before returning a candidate"
	case OperatorNarrowSearch:
		return "limit the search to one measurable change"
	case OperatorRecordFeedback:
		return "record the feedback that motivated the change"
	default:
		return "reuse the best improver program"
	}
}

func improverDirective(operator string) string {
	switch operator {
	case OperatorAddVerification:
		return "verify improvements to the improver itself"
	case OperatorRecordFeedback:
		return "record which solver score changed the improver"
	case OperatorNarrowSearch:
		return "bound self-modification to one strategy change"
	default:
		return "reuse the highest-scoring solver as the next target"
	}
}

func sanitize(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func truncate(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	if max <= 3 {
		return string(runes[:max])
	}
	return string(runes[:max-3]) + "..."
}

func round(v float64, places int) float64 {
	factor := math.Pow(10, float64(places))
	return math.Round(v*factor) / factor
}
