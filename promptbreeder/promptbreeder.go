package promptbreeder

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

const (
	StatusShadow          = "shadow"
	KindTask              = "task"
	KindMutation          = "mutation"
	OperatorAddEvidence   = "add_evidence"
	OperatorAddConstraint = "add_constraint"
	OperatorNarrowScope   = "narrow_scope"
	OperatorSelfReflect   = "self_reflect"
	VerdictOffspringReady = "offspring_ready"
	VerdictStalled        = "stalled"
	VerdictInsufficient   = "insufficient_history"
)

type Config struct {
	MaxRounds      int     `json:"max_rounds"`
	MaxIndividuals int     `json:"max_individuals"`
	Elites         int     `json:"elites"`
	Offspring      int     `json:"offspring"`
	MinGain        float64 `json:"min_gain"`
	MaxPromptChars int     `json:"max_prompt_chars"`
}

type Individual struct {
	ID         string    `json:"id"`
	Kind       string    `json:"kind"`
	Text       string    `json:"text"`
	Score      float64   `json:"score"`
	Generation int       `json:"generation"`
	Source     string    `json:"source,omitempty"`
	CreatedAt  time.Time `json:"created_at,omitempty"`
}

type Offspring struct {
	ID        string `json:"id"`
	ParentID  string `json:"parent_id"`
	Kind      string `json:"kind"`
	Operator  string `json:"operator"`
	Text      string `json:"text"`
	Directive string `json:"directive"`
	Rationale string `json:"rationale"`
}

type Report struct {
	ID                int64        `json:"id,omitempty"`
	RunID             string       `json:"run_id,omitempty"`
	Config            Config       `json:"config"`
	Task              string       `json:"task"`
	Objective         string       `json:"objective,omitempty"`
	Status            string       `json:"status"`
	Verdict           string       `json:"verdict"`
	BestTaskID        string       `json:"best_task_id"`
	BestTaskScore     float64      `json:"best_task_score"`
	BestMutationID    string       `json:"best_mutation_id"`
	BestMutationScore float64      `json:"best_mutation_score"`
	LastTaskGain      float64      `json:"last_task_gain"`
	LastMutationGain  float64      `json:"last_mutation_gain"`
	BreedingPrompt    string       `json:"breeding_prompt"`
	Offspring         []Offspring  `json:"offspring"`
	Individuals       []Individual `json:"individuals"`
	Signals           []string     `json:"signals"`
	CreatedAt         time.Time    `json:"created_at"`
}

func DefaultConfig() Config {
	return Config{
		MaxRounds:      8,
		MaxIndividuals: 800,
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
	if c.MaxIndividuals < 1 || c.MaxIndividuals > 20000 {
		return fmt.Errorf("max_individuals must be 1..20000")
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

func ValidKind(kind string) bool {
	return kind == KindTask || kind == KindMutation
}

func ValidOperator(operator string) bool {
	switch operator {
	case OperatorAddEvidence, OperatorAddConstraint, OperatorNarrowScope, OperatorSelfReflect:
		return true
	default:
		return false
	}
}

func Breed(cfg Config, task, objective string, individuals []Individual) (Report, error) {
	if err := cfg.Validate(); err != nil {
		return Report{}, err
	}
	if sanitize(task) == "" {
		return Report{}, fmt.Errorf("task is required")
	}
	if len(individuals) > cfg.MaxIndividuals {
		return Report{}, fmt.Errorf("individual count %d exceeds max_individuals %d", len(individuals), cfg.MaxIndividuals)
	}
	cleaned, err := cleanIndividuals(individuals, cfg)
	if err != nil {
		return Report{}, err
	}
	tasks := ranked(cleaned, KindTask)
	mutations := ranked(cleaned, KindMutation)
	nextGeneration := 1
	for _, item := range cleaned {
		if item.Generation >= nextGeneration {
			nextGeneration = item.Generation + 1
		}
	}
	taskGain := gainBetweenGenerations(tasks)
	mutationGain := gainBetweenGenerations(mutations)
	report := Report{
		Config:           cfg,
		Task:             sanitize(task),
		Objective:        sanitize(objective),
		Status:           StatusShadow,
		Verdict:          VerdictInsufficient,
		LastTaskGain:     round(taskGain, 4),
		LastMutationGain: round(mutationGain, 4),
		BreedingPrompt: truncate(buildBreedingPrompt(cfg, task, objective, tasks, mutations),
			cfg.MaxPromptChars),
		Individuals: cleaned,
		Signals: []string{
			fmt.Sprintf("task_population=%d", len(tasks)),
			fmt.Sprintf("mutation_population=%d", len(mutations)),
			fmt.Sprintf("task_gain=%.4f", taskGain),
			fmt.Sprintf("mutation_gain=%.4f", mutationGain),
		},
		CreatedAt: time.Now().UTC(),
	}
	if len(tasks) > 0 {
		report.BestTaskID = tasks[0].ID
		report.BestTaskScore = round(tasks[0].Score, 4)
	}
	if len(mutations) > 0 {
		report.BestMutationID = mutations[0].ID
		report.BestMutationScore = round(mutations[0].Score, 4)
	}
	if len(tasks) == 0 || len(mutations) == 0 {
		report.Signals = append(report.Signals, "both task and mutation populations are required")
		return report, nil
	}
	if generationSpread(tasks) >= 2 && generationSpread(mutations) >= 2 &&
		math.Max(taskGain, mutationGain) < cfg.MinGain {
		report.Verdict = VerdictStalled
		report.Signals = append(report.Signals, fmt.Sprintf("gains below min_gain %.4f", cfg.MinGain))
		return report, nil
	}
	offspring, err := breedOffspring(cfg, task, tasks, mutations, nextGeneration)
	if err != nil {
		return Report{}, err
	}
	if len(cleaned)+len(offspring) > cfg.MaxIndividuals {
		return Report{}, fmt.Errorf("offspring would exceed max_individuals %d", cfg.MaxIndividuals)
	}
	report.Verdict = VerdictOffspringReady
	report.Offspring = offspring
	report.Signals = append(report.Signals, fmt.Sprintf("offspring=%d", len(offspring)))
	return report, nil
}

func cleanIndividuals(individuals []Individual, cfg Config) ([]Individual, error) {
	cleaned := make([]Individual, 0, len(individuals))
	seen := make(map[string]bool, len(individuals))
	for _, item := range individuals {
		item.ID = sanitize(item.ID)
		item.Text = sanitize(item.Text)
		item.Source = sanitize(item.Source)
		item.Score = round(item.Score, 4)
		if item.ID == "" {
			return nil, fmt.Errorf("individual has no id")
		}
		if seen[item.ID] {
			return nil, fmt.Errorf("duplicate individual id %s", item.ID)
		}
		if !ValidKind(item.Kind) {
			return nil, fmt.Errorf("individual %s has unsupported kind %s", item.ID, item.Kind)
		}
		if item.Text == "" {
			return nil, fmt.Errorf("individual %s has no text", item.ID)
		}
		if item.Score < 0 || item.Score > 1 {
			return nil, fmt.Errorf("individual %s score must be 0..1", item.ID)
		}
		if item.Generation < 0 || item.Generation > cfg.MaxRounds {
			return nil, fmt.Errorf("individual %s generation must be 0..%d", item.ID, cfg.MaxRounds)
		}
		seen[item.ID] = true
		cleaned = append(cleaned, item)
	}
	return cleaned, nil
}

func ranked(individuals []Individual, kind string) []Individual {
	out := make([]Individual, 0)
	for _, item := range individuals {
		if item.Kind == kind {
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

func generationSpread(individuals []Individual) int {
	seen := make(map[int]bool)
	for _, item := range individuals {
		seen[item.Generation] = true
	}
	return len(seen)
}

func gainBetweenGenerations(individuals []Individual) float64 {
	if generationSpread(individuals) < 2 {
		return 0
	}
	best := make(map[int]float64)
	for _, item := range individuals {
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

func buildBreedingPrompt(cfg Config, task, objective string, tasks, mutations []Individual) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Task:\n%s\n", sanitize(task))
	if text := sanitize(objective); text != "" {
		fmt.Fprintf(&b, "Objective:\n%s\n", text)
	}
	if len(tasks) > 0 {
		fmt.Fprintf(&b, "\nBest task prompt: id=%s generation=%d score=%.4f\n%s\n",
			tasks[0].ID, tasks[0].Generation, tasks[0].Score, truncate(tasks[0].Text, 500))
	}
	if len(mutations) > 0 {
		fmt.Fprintf(&b, "\nBest mutation prompt: id=%s generation=%d score=%.4f\n%s\n",
			mutations[0].ID, mutations[0].Generation, mutations[0].Score, truncate(mutations[0].Text, 500))
	}
	b.WriteString("\nElite task prompts:\n")
	for i, item := range taskElites(tasks, cfg.Elites) {
		fmt.Fprintf(&b, "%d. id=%s score=%.4f %s\n", i+1, item.ID, item.Score,
			truncate(item.Text, 240))
	}
	b.WriteString("\nElite mutation prompts:\n")
	for i, item := range taskElites(mutations, cfg.Elites) {
		fmt.Fprintf(&b, "%d. id=%s score=%.4f %s\n", i+1, item.ID, item.Score,
			truncate(item.Text, 240))
	}
	b.WriteString("\nEvolve both the task prompts and the mutation prompts that produce them.")
	return b.String()
}

func taskElites(individuals []Individual, limit int) []Individual {
	if limit > len(individuals) {
		limit = len(individuals)
	}
	return individuals[:limit]
}

func breedOffspring(cfg Config, task string, tasks, mutations []Individual, generation int) ([]Offspring, error) {
	taskOps := []string{OperatorAddEvidence, OperatorAddConstraint, OperatorNarrowScope, OperatorSelfReflect}
	mutationOps := []string{OperatorSelfReflect, OperatorNarrowScope, OperatorAddEvidence, OperatorAddConstraint}
	taskParents := taskElites(tasks, cfg.Elites)
	mutationParents := taskElites(mutations, cfg.Elites)
	bestMutationDirective := mutations[0].Text
	bestTask := tasks[0]
	offspring := make([]Offspring, 0, cfg.Offspring*2)
	for i := 0; i < cfg.Offspring; i++ {
		parent := taskParents[i%len(taskParents)]
		operator := taskOps[i%len(taskOps)]
		directive := operatorDirective(operator)
		if operator == OperatorSelfReflect {
			directive = bestMutationDirective
		}
		offspring = append(offspring, Offspring{
			ID:        fmt.Sprintf("pb-t-g%d-%02d", generation, i+1),
			ParentID:  parent.ID,
			Kind:      KindTask,
			Operator:  operator,
			Text:      mutateTask(parent.Text, operator, directive, task),
			Directive: directive,
			Rationale: fmt.Sprintf("task parent %s via %s", parent.ID, operator),
		})
	}
	for i := 0; i < cfg.Offspring; i++ {
		parent := mutationParents[i%len(mutationParents)]
		operator := mutationOps[i%len(mutationOps)]
		directive := mutationDirective(operator)
		offspring = append(offspring, Offspring{
			ID:        fmt.Sprintf("pb-m-g%d-%02d", generation, i+1),
			ParentID:  parent.ID,
			Kind:      KindMutation,
			Operator:  operator,
			Text:      mutateMutation(parent.Text, operator, bestTask, task),
			Directive: directive,
			Rationale: fmt.Sprintf("mutation parent %s via %s", parent.ID, operator),
		})
	}
	return offspring, nil
}

func mutateTask(text, operator, directive, task string) string {
	var b strings.Builder
	b.WriteString(text)
	switch operator {
	case OperatorAddEvidence:
		b.WriteString(" Before concluding, cite concrete evidence.")
	case OperatorAddConstraint:
		b.WriteString(" Respect the stated constraints exactly.")
	case OperatorNarrowScope:
		b.WriteString(" Stay within the requested scope and avoid unrelated advice.")
	case OperatorSelfReflect:
		fmt.Fprintf(&b, " Mutation directive: %s.", directive)
	}
	fmt.Fprintf(&b, " Optimize for: %s.", truncate(task, 240))
	return truncate(b.String(), 4000)
}

func mutateMutation(text, operator string, bestTask Individual, task string) string {
	var b strings.Builder
	b.WriteString(text)
	switch operator {
	case OperatorSelfReflect:
		fmt.Fprintf(&b, " Vary the mutation strategy itself; preserve what improved task prompt %s (score %.4f).",
			bestTask.ID, bestTask.Score)
	case OperatorNarrowScope:
		b.WriteString(" Keep each mutation focused on one measurable instruction change.")
	case OperatorAddEvidence:
		b.WriteString(" Record which scored attempt motivated each mutation.")
	case OperatorAddConstraint:
		b.WriteString(" Respect the evaluated objective and avoid unbounded rewrites.")
	}
	fmt.Fprintf(&b, " Next target task: %s.", truncate(task, 240))
	return truncate(b.String(), 4000)
}

func operatorDirective(operator string) string {
	switch operator {
	case OperatorAddEvidence:
		return "add concrete evidence before conclusions"
	case OperatorAddConstraint:
		return "respect the stated constraints exactly"
	case OperatorNarrowScope:
		return "stay within the requested scope"
	default:
		return "reflect on prior fitness and revise the prompt"
	}
}

func mutationDirective(operator string) string {
	switch operator {
	case OperatorSelfReflect:
		return "improve the mutation prompt itself using task fitness feedback"
	case OperatorNarrowScope:
		return "limit the mutation to one measurable instruction change"
	case OperatorAddEvidence:
		return "record the scored attempt that motivates the mutation"
	default:
		return "keep mutation bounded by the evaluated objective"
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
