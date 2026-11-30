package anchorgui

import (
	"fmt"
	"strings"
	"time"
)

const (
	StatusShadow           = "shadow"
	SignalMatch            = "match"
	SignalMismatch         = "mismatch"
	VerdictNoMismatch      = "no_mismatch"
	VerdictCorrectionReady = "correction_ready"
)

type Config struct {
	WindowSize       int     `json:"window_size"`
	MaxSummaryChars  int     `json:"max_summary_chars"`
	MinMismatchScore float64 `json:"min_mismatch_score"`
	MaxStrategies    int     `json:"max_strategies"`
}

type Step struct {
	ID         string `json:"id"`
	Expected   string `json:"expected"`
	Observed   string `json:"observed"`
	Screenshot string `json:"screenshot"`
	Note       string `json:"note"`
}

type Anchor struct {
	ID            string  `json:"id"`
	StepID        string  `json:"step_id"`
	Signal        string  `json:"signal"`
	MismatchScore float64 `json:"mismatch_score"`
	Summary       string  `json:"summary"`
	EvidenceRef   string  `json:"evidence_ref"`
	Note          string  `json:"note"`
}

type Strategy struct {
	ID              string   `json:"id"`
	TaskPattern     string   `json:"task_pattern"`
	Rule            string   `json:"rule"`
	EvidenceStepIDs []string `json:"evidence_step_ids"`
	Confidence      float64  `json:"confidence"`
	UseCount        int      `json:"use_count"`
}

type Episode struct {
	ID    string `json:"id"`
	Task  string `json:"task"`
	Steps []Step `json:"steps"`
}

type Report struct {
	ID              int64      `json:"id,omitempty"`
	RunID           string     `json:"run_id"`
	Task            string     `json:"task"`
	Config          Config     `json:"config"`
	Status          string     `json:"status"`
	Verdict         string     `json:"verdict"`
	Context         string     `json:"context"`
	IntraTrial      []Anchor   `json:"intra_trial"`
	CrossTrial      []Strategy `json:"cross_trial"`
	FocusedSteps    []string   `json:"focused_steps"`
	EvidenceCount   int        `json:"evidence_count"`
	CompressedCount int        `json:"compressed_count"`
	Signals         []string   `json:"signals"`
	CreatedAt       time.Time  `json:"created_at"`
}

func DefaultConfig() Config {
	return Config{
		WindowSize:       4,
		MaxSummaryChars:  180,
		MinMismatchScore: 0.5,
		MaxStrategies:    8,
	}
}

func ValidSignal(signal string) bool {
	return signal == SignalMatch || signal == SignalMismatch
}

func Validate(cfg Config, episode Episode, strategies []Strategy) error {
	if cfg.WindowSize < 0 || cfg.MaxSummaryChars < 0 || cfg.MaxStrategies < 0 {
		return fmt.Errorf("config values must not be negative")
	}
	if cfg.MinMismatchScore < 0 || cfg.MinMismatchScore > 1 {
		return fmt.Errorf("min_mismatch_score must be 0..1")
	}
	if strings.TrimSpace(episode.ID) == "" {
		return fmt.Errorf("episode id is required")
	}
	if strings.TrimSpace(episode.Task) == "" {
		return fmt.Errorf("episode task is required")
	}
	if len(episode.Steps) == 0 {
		return fmt.Errorf("episode requires at least one step")
	}
	seenSteps := map[string]bool{}
	for _, step := range episode.Steps {
		if strings.TrimSpace(step.ID) == "" {
			return fmt.Errorf("step id is required")
		}
		if seenSteps[step.ID] {
			return fmt.Errorf("duplicate step id: %s", step.ID)
		}
		seenSteps[step.ID] = true
		if strings.TrimSpace(step.Expected) == "" {
			return fmt.Errorf("step %s expected state is required", step.ID)
		}
		if strings.TrimSpace(step.Observed) == "" {
			return fmt.Errorf("step %s observed state is required", step.ID)
		}
	}
	seenStrategies := map[string]bool{}
	for _, strategy := range strategies {
		if strings.TrimSpace(strategy.ID) == "" {
			return fmt.Errorf("strategy id is required")
		}
		if seenStrategies[strategy.ID] {
			return fmt.Errorf("duplicate strategy id: %s", strategy.ID)
		}
		seenStrategies[strategy.ID] = true
		if strings.TrimSpace(strategy.Rule) == "" {
			return fmt.Errorf("strategy %s rule is required", strategy.ID)
		}
		if strategy.Confidence < 0 || strategy.Confidence > 1 {
			return fmt.Errorf("strategy %s confidence must be 0..1", strategy.ID)
		}
	}
	return nil
}

func Analyze(cfg Config, episode Episode, strategies []Strategy) (Report, error) {
	if err := Validate(cfg, episode, strategies); err != nil {
		return Report{}, err
	}
	cfg = normalizeConfig(cfg)
	anchors := make([]Anchor, 0, len(episode.Steps))
	focused := make([]string, 0)
	focusedSet := map[string]bool{}
	evidenceCount := 0
	compressedCount := 0

	for _, step := range episode.Steps {
		score := 1 - tokenOverlap(step.Expected, step.Observed)
		if score < 0 {
			score = 0
		}
		if score > 1 {
			score = 1
		}
		mismatch := score >= cfg.MinMismatchScore
		anchor := Anchor{
			ID:            "anchor-" + episode.ID + "-" + step.ID,
			StepID:        step.ID,
			Signal:        SignalMatch,
			MismatchScore: score,
			Summary:       summarize(step.Observed, cfg.MaxSummaryChars),
		}
		if step.Note != "" {
			anchor.Note = summarize(step.Note, cfg.MaxSummaryChars)
		}
		if mismatch {
			anchor.Signal = SignalMismatch
			anchor.EvidenceRef = step.Screenshot
			if step.Screenshot != "" {
				evidenceCount++
			}
			focused = append(focused, step.ID)
			focusedSet[step.ID] = true
		} else {
			compressedCount++
		}
		anchors = append(anchors, anchor)
	}

	start := 0
	if len(anchors) > cfg.WindowSize {
		start = len(anchors) - cfg.WindowSize
	}
	intraTrial := append([]Anchor(nil), anchors[start:]...)

	crossTrial := make([]Strategy, 0, len(strategies)+len(focused))
	for _, strategy := range strategies {
		updated := strategy
		hits := 0
		for _, stepID := range strategy.EvidenceStepIDs {
			if focusedSet[stepID] {
				hits++
			}
		}
		if hits > 0 {
			updated.Confidence += 0.05 * float64(hits)
			if updated.Confidence > 1 {
				updated.Confidence = 1
			}
		}
		crossTrial = append(crossTrial, updated)
	}
	for _, step := range episode.Steps {
		if !focusedSet[step.ID] || len(crossTrial) >= cfg.MaxStrategies {
			continue
		}
		rule := fmt.Sprintf("At step %s, compare expected '%s' with observed '%s' from visual evidence before acting.",
			step.ID, summarize(step.Expected, 80), summarize(step.Observed, 80))
		crossTrial = append(crossTrial, Strategy{
			ID:              "candidate-" + episode.ID + "-" + step.ID,
			TaskPattern:     episode.Task,
			Rule:            rule,
			EvidenceStepIDs: []string{step.ID},
			Confidence:      0.5,
		})
	}
	if len(crossTrial) > cfg.MaxStrategies {
		crossTrial = crossTrial[:cfg.MaxStrategies]
	}

	verdict := VerdictNoMismatch
	if len(focused) > 0 {
		verdict = VerdictCorrectionReady
	}
	signals := []string{
		fmt.Sprintf("steps=%d", len(episode.Steps)),
		fmt.Sprintf("window=%d", len(intraTrial)),
		fmt.Sprintf("compressed=%d", compressedCount),
		fmt.Sprintf("mismatches=%d", len(focused)),
		fmt.Sprintf("visual_evidence=%d", evidenceCount),
		fmt.Sprintf("strategies=%d", len(crossTrial)),
	}

	report := Report{
		RunID:           "anchorgui-" + episode.ID,
		Task:            episode.Task,
		Config:          cfg,
		Status:          StatusShadow,
		Verdict:         verdict,
		IntraTrial:      intraTrial,
		CrossTrial:      crossTrial,
		FocusedSteps:    focused,
		EvidenceCount:   evidenceCount,
		CompressedCount: compressedCount,
		Signals:         signals,
		CreatedAt:       time.Now().UTC(),
	}
	report.Context = buildContext(report)
	return report, nil
}

func normalizeConfig(cfg Config) Config {
	defaults := DefaultConfig()
	if cfg.WindowSize <= 0 {
		cfg.WindowSize = defaults.WindowSize
	}
	if cfg.MaxSummaryChars <= 0 {
		cfg.MaxSummaryChars = defaults.MaxSummaryChars
	}
	if cfg.MaxStrategies <= 0 {
		cfg.MaxStrategies = defaults.MaxStrategies
	}
	if cfg.MinMismatchScore == 0 {
		cfg.MinMismatchScore = defaults.MinMismatchScore
	}
	return cfg
}

func tokenOverlap(a, b string) float64 {
	left := tokenSet(a)
	right := tokenSet(b)
	if len(left) == 0 && len(right) == 0 {
		return 1
	}
	intersection := 0
	for token := range left {
		if right[token] {
			intersection++
		}
	}
	union := len(left) + len(right) - intersection
	if union == 0 {
		return 1
	}
	return float64(intersection) / float64(union)
}

func tokenSet(value string) map[string]bool {
	fields := strings.Fields(strings.ToLower(value))
	tokens := make(map[string]bool, len(fields))
	for _, field := range fields {
		field = strings.Trim(field, ".,:;!?()[]{}\"'")
		if field != "" {
			tokens[field] = true
		}
	}
	return tokens
}

func summarize(value string, maxChars int) string {
	fields := strings.Fields(value)
	summary := strings.Join(fields, " ")
	if maxChars <= 0 || len(summary) <= maxChars {
		return summary
	}
	if maxChars <= 3 {
		return summary[:maxChars]
	}
	return summary[:maxChars-3] + "..."
}

func buildContext(report Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "intra_trial_window=%d\n", len(report.IntraTrial))
	for _, anchor := range report.IntraTrial {
		fmt.Fprintf(&b, "step=%s signal=%s score=%.2f summary=%s",
			anchor.StepID, anchor.Signal, anchor.MismatchScore, anchor.Summary)
		if anchor.EvidenceRef != "" {
			fmt.Fprintf(&b, " evidence=%s", anchor.EvidenceRef)
		}
		if anchor.Note != "" {
			fmt.Fprintf(&b, " note=%s", anchor.Note)
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "cross_trial_focus=%v\n", report.FocusedSteps)
	for _, strategy := range report.CrossTrial {
		fmt.Fprintf(&b, "strategy=%s confidence=%.2f evidence=%v rule=%s\n",
			strategy.ID, strategy.Confidence, strategy.EvidenceStepIDs, strategy.Rule)
	}
	b.WriteString("status=shadow\n")
	return b.String()
}
