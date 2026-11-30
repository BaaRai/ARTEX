package dspy

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	StatusShadow             = "shadow"
	StrategyBootstrapFewShot = "bootstrap_fewshot"
	StrategyLabeledFewShot   = "labeled_fewshot"
	VerdictCompiled          = "compiled"
	VerdictInsufficient      = "insufficient_examples"
)

type Config struct {
	MaxSteps          int     `json:"max_steps"`
	MaxDemonstrations int     `json:"max_demonstrations"`
	MinScore          float64 `json:"min_score"`
	MaxPromptChars    int     `json:"max_prompt_chars"`
	Strategy          string  `json:"strategy"`
}

type Signature struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Inputs      []string `json:"inputs"`
	Outputs     []string `json:"outputs"`
	Instruction string   `json:"instruction,omitempty"`
}

type Module struct {
	ID             string   `json:"id"`
	SignatureID    string   `json:"signature_id"`
	Kind           string   `json:"kind,omitempty"`
	Prompt         string   `json:"prompt"`
	Score          float64  `json:"score"`
	Demonstrations []string `json:"demonstrations,omitempty"`
	Source         string   `json:"source,omitempty"`
}

type Example struct {
	ID          string  `json:"id"`
	SignatureID string  `json:"signature_id"`
	Input       string  `json:"input"`
	Output      string  `json:"output"`
	Score       float64 `json:"score"`
}

type Selection struct {
	SignatureID    string   `json:"signature_id"`
	ModuleID       string   `json:"module_id"`
	ModuleScore    float64  `json:"module_score"`
	Demonstrations []string `json:"demonstrations"`
	ExampleIDs     []string `json:"example_ids"`
	Rationale      string   `json:"rationale"`
}

type Report struct {
	ID             int64       `json:"id,omitempty"`
	RunID          string      `json:"run_id,omitempty"`
	Config         Config      `json:"config"`
	Task           string      `json:"task"`
	Metric         string      `json:"metric,omitempty"`
	Status         string      `json:"status"`
	Verdict        string      `json:"verdict"`
	CompiledPrompt string      `json:"compiled_prompt"`
	Selections     []Selection `json:"selections"`
	Signals        []string    `json:"signals"`
	CreatedAt      time.Time   `json:"created_at"`
}

func DefaultConfig() Config {
	return Config{
		MaxSteps:          8,
		MaxDemonstrations: 4,
		MinScore:          0.5,
		MaxPromptChars:    8000,
		Strategy:          StrategyBootstrapFewShot,
	}
}

func (c Config) Validate() error {
	if c.MaxSteps < 1 || c.MaxSteps > 64 {
		return fmt.Errorf("max_steps must be 1..64")
	}
	if c.MaxDemonstrations < 0 || c.MaxDemonstrations > 32 {
		return fmt.Errorf("max_demonstrations must be 0..32")
	}
	if c.MinScore < 0 || c.MinScore > 1 {
		return fmt.Errorf("min_score must be 0..1")
	}
	if c.MaxPromptChars < 200 || c.MaxPromptChars > 100000 {
		return fmt.Errorf("max_prompt_chars must be 200..100000")
	}
	switch c.Strategy {
	case StrategyBootstrapFewShot, StrategyLabeledFewShot:
		return nil
	default:
		return fmt.Errorf("unsupported strategy %s", c.Strategy)
	}
}

func ValidStrategy(strategy string) bool {
	return strategy == StrategyBootstrapFewShot || strategy == StrategyLabeledFewShot
}

func Compile(cfg Config, task, metric string, signatures []Signature, modules []Module, examples []Example) (Report, error) {
	if err := cfg.Validate(); err != nil {
		return Report{}, err
	}
	if sanitize(task) == "" {
		return Report{}, fmt.Errorf("task is required")
	}
	if len(signatures) > cfg.MaxSteps {
		return Report{}, fmt.Errorf("signature count %d exceeds max_steps %d", len(signatures), cfg.MaxSteps)
	}
	cleanSignatures, err := cleanSignatures(signatures)
	if err != nil {
		return Report{}, err
	}
	cleanModules, err := cleanModules(modules, cleanSignatures)
	if err != nil {
		return Report{}, err
	}
	cleanExamples, err := cleanExamples(examples, cleanSignatures)
	if err != nil {
		return Report{}, err
	}
	report := Report{
		Config:         cfg,
		Task:           sanitize(task),
		Metric:         sanitize(metric),
		Status:         StatusShadow,
		Verdict:        VerdictCompiled,
		CompiledPrompt: "",
		Selections:     make([]Selection, 0),
		Signals: []string{
			fmt.Sprintf("signatures=%d", len(cleanSignatures)),
			fmt.Sprintf("modules=%d", len(cleanModules)),
			fmt.Sprintf("examples=%d", len(cleanExamples)),
			fmt.Sprintf("strategy=%s", cfg.Strategy),
		},
		CreatedAt: time.Now().UTC(),
	}
	moduleBySignature := groupModules(cleanModules)
	examplesBySignature := groupExamples(cleanExamples)
	insufficient := false
	for _, signature := range cleanSignatures {
		candidates := moduleBySignature[signature.ID]
		if len(candidates) == 0 {
			return Report{}, fmt.Errorf("signature %s has no module", signature.ID)
		}
		selected := candidates[0]
		demos, exampleIDs := bootstrap(cfg, signature.ID, examplesBySignature[signature.ID])
		if len(demos) == 0 {
			insufficient = true
		}
		report.Selections = append(report.Selections, Selection{
			SignatureID:    signature.ID,
			ModuleID:       selected.ID,
			ModuleScore:    round(selected.Score, 4),
			Demonstrations: demos,
			ExampleIDs:     exampleIDs,
			Rationale: fmt.Sprintf("selected module %s with score %.4f and %d demonstrations",
				selected.ID, selected.Score, len(demos)),
		})
	}
	report.CompiledPrompt = truncate(buildPrompt(task, metric, cleanSignatures, report.Selections), cfg.MaxPromptChars)
	if insufficient {
		report.Verdict = VerdictInsufficient
		report.Signals = append(report.Signals, "at least one signature has no qualifying demonstration")
		return report, nil
	}
	report.Signals = append(report.Signals, fmt.Sprintf("compiled_steps=%d", len(report.Selections)))
	return report, nil
}

func cleanSignatures(signatures []Signature) ([]Signature, error) {
	cleaned := make([]Signature, 0, len(signatures))
	seen := make(map[string]bool, len(signatures))
	for _, item := range signatures {
		item.ID = sanitize(item.ID)
		item.Name = sanitize(item.Name)
		item.Instruction = sanitize(item.Instruction)
		item.Inputs = cleanFields(item.Inputs)
		item.Outputs = cleanFields(item.Outputs)
		if item.ID == "" {
			return nil, fmt.Errorf("signature has no id")
		}
		if seen[item.ID] {
			return nil, fmt.Errorf("duplicate signature id %s", item.ID)
		}
		if len(item.Inputs) == 0 || len(item.Outputs) == 0 {
			return nil, fmt.Errorf("signature %s needs inputs and outputs", item.ID)
		}
		seen[item.ID] = true
		cleaned = append(cleaned, item)
	}
	return cleaned, nil
}

func cleanModules(modules []Module, signatures []Signature) ([]Module, error) {
	known := make(map[string]bool, len(signatures))
	for _, item := range signatures {
		known[item.ID] = true
	}
	cleaned := make([]Module, 0, len(modules))
	seen := make(map[string]bool, len(modules))
	for _, item := range modules {
		item.ID = sanitize(item.ID)
		item.SignatureID = sanitize(item.SignatureID)
		item.Kind = sanitize(item.Kind)
		item.Prompt = sanitize(item.Prompt)
		item.Source = sanitize(item.Source)
		item.Demonstrations = cleanFields(item.Demonstrations)
		if item.ID == "" {
			return nil, fmt.Errorf("module has no id")
		}
		if seen[item.ID] {
			return nil, fmt.Errorf("duplicate module id %s", item.ID)
		}
		if !known[item.SignatureID] {
			return nil, fmt.Errorf("module %s references unknown signature %s", item.ID, item.SignatureID)
		}
		if item.Prompt == "" {
			return nil, fmt.Errorf("module %s has no prompt", item.ID)
		}
		if item.Score < 0 || item.Score > 1 {
			return nil, fmt.Errorf("module %s score must be 0..1", item.ID)
		}
		seen[item.ID] = true
		cleaned = append(cleaned, item)
	}
	return cleaned, nil
}

func cleanExamples(examples []Example, signatures []Signature) ([]Example, error) {
	known := make(map[string]bool, len(signatures))
	for _, item := range signatures {
		known[item.ID] = true
	}
	cleaned := make([]Example, 0, len(examples))
	seen := make(map[string]bool, len(examples))
	for _, item := range examples {
		item.ID = sanitize(item.ID)
		item.SignatureID = sanitize(item.SignatureID)
		item.Input = sanitize(item.Input)
		item.Output = sanitize(item.Output)
		if item.ID == "" {
			return nil, fmt.Errorf("example has no id")
		}
		if seen[item.ID] {
			return nil, fmt.Errorf("duplicate example id %s", item.ID)
		}
		if !known[item.SignatureID] {
			return nil, fmt.Errorf("example %s references unknown signature %s", item.ID, item.SignatureID)
		}
		if item.Input == "" || item.Output == "" {
			return nil, fmt.Errorf("example %s needs input and output", item.ID)
		}
		if item.Score < 0 || item.Score > 1 {
			return nil, fmt.Errorf("example %s score must be 0..1", item.ID)
		}
		seen[item.ID] = true
		cleaned = append(cleaned, item)
	}
	return cleaned, nil
}

func cleanFields(fields []string) []string {
	out := make([]string, 0, len(fields))
	seen := make(map[string]bool, len(fields))
	for _, field := range fields {
		field = sanitize(field)
		if field == "" || seen[field] {
			continue
		}
		seen[field] = true
		out = append(out, field)
	}
	return out
}

func groupModules(modules []Module) map[string][]Module {
	grouped := make(map[string][]Module)
	for _, item := range modules {
		grouped[item.SignatureID] = append(grouped[item.SignatureID], item)
	}
	for _, items := range grouped {
		sort.Slice(items, func(i, j int) bool {
			if items[i].Score != items[j].Score {
				return items[i].Score > items[j].Score
			}
			if len(items[i].Demonstrations) != len(items[j].Demonstrations) {
				return len(items[i].Demonstrations) > len(items[j].Demonstrations)
			}
			return items[i].ID < items[j].ID
		})
	}
	return grouped
}

func groupExamples(examples []Example) map[string][]Example {
	grouped := make(map[string][]Example)
	for _, item := range examples {
		grouped[item.SignatureID] = append(grouped[item.SignatureID], item)
	}
	for _, items := range grouped {
		sort.Slice(items, func(i, j int) bool {
			if items[i].Score != items[j].Score {
				return items[i].Score > items[j].Score
			}
			return items[i].ID < items[j].ID
		})
	}
	return grouped
}

func bootstrap(cfg Config, signatureID string, examples []Example) ([]string, []string) {
	demos := make([]string, 0, cfg.MaxDemonstrations)
	ids := make([]string, 0, cfg.MaxDemonstrations)
	for _, item := range examples {
		if item.Score < cfg.MinScore {
			continue
		}
		demos = append(demos, fmt.Sprintf("Input: %s\nOutput: %s", truncate(item.Input, 400), truncate(item.Output, 400)))
		ids = append(ids, item.ID)
		if len(demos) >= cfg.MaxDemonstrations {
			break
		}
	}
	return demos, ids
}

func buildPrompt(task, metric string, signatures []Signature, selections []Selection) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Compiled DSPy-style text transformation graph.\nTask: %s\n", sanitize(task))
	if text := sanitize(metric); text != "" {
		fmt.Fprintf(&b, "Metric: %s\n", text)
	}
	for i, signature := range signatures {
		fmt.Fprintf(&b, "\nStep %d — %s (%s)\n", i+1, signature.ID, signature.Name)
		fmt.Fprintf(&b, "Inputs: %s\nOutputs: %s\n", strings.Join(signature.Inputs, ", "), strings.Join(signature.Outputs, ", "))
		if signature.Instruction != "" {
			fmt.Fprintf(&b, "Instruction: %s\n", signature.Instruction)
		}
		if i < len(selections) {
			selection := selections[i]
			fmt.Fprintf(&b, "Module: %s (score %.4f)\n", selection.ModuleID, selection.ModuleScore)
			for j, demo := range selection.Demonstrations {
				fmt.Fprintf(&b, "Demo %d:\n%s\n", j+1, demo)
			}
		}
	}
	b.WriteString("\nReturn typed outputs for the final signature. Do not change the declared fields.")
	return b.String()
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
	factor := 1.0
	for i := 0; i < places; i++ {
		factor *= 10
	}
	return float64(int64(v*factor+0.5)) / factor
}
