package opro

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

const (
	StatusShadow         = "shadow"
	VerdictProposalReady = "proposal_ready"
	VerdictStalled       = "stalled"
	VerdictInsufficient  = "insufficient_history"
)

type Config struct {
	MaxRounds      int     `json:"max_rounds"`
	MaxCandidates  int     `json:"max_candidates"`
	BatchSize      int     `json:"batch_size"`
	TopK           int     `json:"top_k"`
	MinGain        float64 `json:"min_gain"`
	MaxPromptChars int     `json:"max_prompt_chars"`
}

type Candidate struct {
	ID        string    `json:"id"`
	Round     int       `json:"round"`
	Text      string    `json:"text"`
	Score     float64   `json:"score"`
	Source    string    `json:"source,omitempty"`
	CreatedAt time.Time `json:"created_at,omitempty"`
}

type Proposal struct {
	ID        string `json:"id"`
	ParentID  string `json:"parent_id"`
	Text      string `json:"text"`
	Rationale string `json:"rationale"`
}

type Report struct {
	ID              int64       `json:"id,omitempty"`
	RunID           string      `json:"run_id,omitempty"`
	Config          Config      `json:"config"`
	Task            string      `json:"task"`
	Objective       string      `json:"objective,omitempty"`
	Constraints     []string    `json:"constraints"`
	Status          string      `json:"status"`
	Verdict         string      `json:"verdict"`
	BestCandidateID string      `json:"best_candidate_id"`
	BestScore       float64     `json:"best_score"`
	LastGain        float64     `json:"last_gain"`
	Prompt          string      `json:"prompt"`
	Proposals       []Proposal  `json:"proposals"`
	Candidates      []Candidate `json:"candidates"`
	Signals         []string    `json:"signals"`
	CreatedAt       time.Time   `json:"created_at"`
}

func DefaultConfig() Config {
	return Config{
		MaxRounds:      8,
		MaxCandidates:  500,
		BatchSize:      4,
		TopK:           2,
		MinGain:        0.01,
		MaxPromptChars: 4000,
	}
}

func (c Config) Validate() error {
	if c.MaxRounds < 1 || c.MaxRounds > 1000 {
		return fmt.Errorf("max_rounds must be 1..1000")
	}
	if c.MaxCandidates < 1 || c.MaxCandidates > 10000 {
		return fmt.Errorf("max_candidates must be 1..10000")
	}
	if c.BatchSize < 1 || c.BatchSize > 32 {
		return fmt.Errorf("batch_size must be 1..32")
	}
	if c.TopK < 1 || c.TopK > c.BatchSize {
		return fmt.Errorf("top_k must be 1..batch_size")
	}
	if c.MinGain < 0 || c.MinGain > 1 {
		return fmt.Errorf("min_gain must be 0..1")
	}
	if c.MaxPromptChars < 200 || c.MaxPromptChars > 100000 {
		return fmt.Errorf("max_prompt_chars must be 200..100000")
	}
	return nil
}

func Optimize(cfg Config, task, objective string, constraints []string, candidates []Candidate) (Report, error) {
	if err := cfg.Validate(); err != nil {
		return Report{}, err
	}
	if sanitize(task) == "" {
		return Report{}, fmt.Errorf("task is required")
	}
	if len(candidates) > cfg.MaxCandidates {
		return Report{}, fmt.Errorf("candidate count %d exceeds max_candidates %d", len(candidates), cfg.MaxCandidates)
	}
	cleaned, err := cleanCandidates(candidates, cfg)
	if err != nil {
		return Report{}, err
	}
	sorted := append([]Candidate(nil), cleaned...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Score != sorted[j].Score {
			return sorted[i].Score > sorted[j].Score
		}
		if sorted[i].Round != sorted[j].Round {
			return sorted[i].Round < sorted[j].Round
		}
		return sorted[i].ID < sorted[j].ID
	})
	rounds := roundsSeen(cleaned)
	lastGain := gainBetweenRounds(cleaned)
	nextRound := 1
	for _, r := range rounds {
		if r >= nextRound {
			nextRound = r + 1
		}
	}
	report := Report{
		Config:      cfg,
		Task:        sanitize(task),
		Objective:   sanitize(objective),
		Constraints: sanitizeList(constraints),
		Status:      StatusShadow,
		Verdict:     VerdictInsufficient,
		LastGain:    round(lastGain, 4),
		Prompt:      truncate(buildPrompt(cfg, task, objective, constraints, sorted), cfg.MaxPromptChars),
		Candidates:  sorted,
		Signals: []string{
			fmt.Sprintf("history=%d", len(sorted)),
			fmt.Sprintf("rounds=%d", len(rounds)),
			fmt.Sprintf("gain=%.4f", lastGain),
		},
		CreatedAt: time.Now().UTC(),
	}
	if len(sorted) > 0 {
		report.BestCandidateID = sorted[0].ID
		report.BestScore = round(sorted[0].Score, 4)
	}
	if len(sorted) == 0 {
		report.Signals = append(report.Signals, "no evaluated candidates were supplied")
		return report, nil
	}
	if len(rounds) >= 2 && lastGain < cfg.MinGain {
		report.Verdict = VerdictStalled
		report.Signals = append(report.Signals, fmt.Sprintf("gain below min_gain %.4f", cfg.MinGain))
		return report, nil
	}
	report.Verdict = VerdictProposalReady
	report.Proposals = propose(cfg, task, constraints, sorted, nextRound)
	report.Signals = append(report.Signals, fmt.Sprintf("proposals=%d", len(report.Proposals)))
	return report, nil
}

func cleanCandidates(candidates []Candidate, cfg Config) ([]Candidate, error) {
	cleaned := make([]Candidate, 0, len(candidates))
	seen := make(map[string]bool, len(candidates))
	for _, c := range candidates {
		c.ID = sanitize(c.ID)
		c.Text = sanitize(c.Text)
		c.Source = sanitize(c.Source)
		c.Score = round(c.Score, 4)
		if c.ID == "" {
			return nil, fmt.Errorf("candidate has no id")
		}
		if seen[c.ID] {
			return nil, fmt.Errorf("duplicate candidate id %s", c.ID)
		}
		if c.Text == "" {
			return nil, fmt.Errorf("candidate %s has no text", c.ID)
		}
		if c.Score < 0 || c.Score > 1 {
			return nil, fmt.Errorf("candidate %s score must be 0..1", c.ID)
		}
		if c.Round < 0 || c.Round > cfg.MaxRounds {
			return nil, fmt.Errorf("candidate %s round must be 0..%d", c.ID, cfg.MaxRounds)
		}
		seen[c.ID] = true
		cleaned = append(cleaned, c)
	}
	return cleaned, nil
}

func roundsSeen(candidates []Candidate) []int {
	set := make(map[int]bool)
	for _, c := range candidates {
		set[c.Round] = true
	}
	rounds := make([]int, 0, len(set))
	for r := range set {
		rounds = append(rounds, r)
	}
	sort.Ints(rounds)
	return rounds
}

func gainBetweenRounds(candidates []Candidate) float64 {
	best := make(map[int]float64)
	for _, c := range candidates {
		if score, ok := best[c.Round]; !ok || c.Score > score {
			best[c.Round] = c.Score
		}
	}
	rounds := roundsSeen(candidates)
	if len(rounds) < 2 {
		return 0
	}
	return best[rounds[len(rounds)-1]] - best[rounds[len(rounds)-2]]
}

func buildPrompt(cfg Config, task, objective string, constraints []string, sorted []Candidate) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Task:\n%s\n", sanitize(task))
	if text := sanitize(objective); text != "" {
		fmt.Fprintf(&b, "Objective:\n%s\n", text)
	}
	if parts := sanitizeList(constraints); len(parts) > 0 {
		b.WriteString("Constraints:\n")
		for _, part := range parts {
			fmt.Fprintf(&b, "- %s\n", part)
		}
	}
	b.WriteString("\nEvaluated attempts, best first:\n")
	candidateChars := cfg.MaxPromptChars / 4
	if candidateChars > 400 {
		candidateChars = 400
	}
	if candidateChars < 80 {
		candidateChars = 80
	}
	for i, c := range sorted {
		text := truncate(c.Text, candidateChars)
		fmt.Fprintf(&b, "%d. id=%s round=%d score=%.4f\n%s\n", i+1, c.ID, c.Round, c.Score, text)
	}
	b.WriteString("\nPropose a new instruction that preserves what worked and corrects what did not. Return only the instruction.")
	return b.String()
}

func propose(cfg Config, task string, constraints []string, sorted []Candidate, nextRound int) []Proposal {
	n := cfg.TopK
	if n > len(sorted) {
		n = len(sorted)
	}
	proposals := make([]Proposal, 0, cfg.BatchSize)
	for i := 0; i < n && len(proposals) < cfg.BatchSize; i++ {
		parent := sorted[i]
		var b strings.Builder
		b.WriteString(parent.Text)
		fmt.Fprintf(&b, "\nRefine from candidate %s (observed score %.4f).", parent.ID, parent.Score)
		if parts := sanitizeList(constraints); len(parts) > 0 {
			fmt.Fprintf(&b, " Respect constraints: %s.", strings.Join(parts, "; "))
		} else {
			b.WriteString(" Keep the instruction concise, specific and testable.")
		}
		if text := sanitize(task); text != "" {
			fmt.Fprintf(&b, " Optimize for: %s.", truncate(text, 240))
		}
		proposals = append(proposals, Proposal{
			ID:        fmt.Sprintf("opro-p%d-r%02d", nextRound, i+1),
			ParentID:  parent.ID,
			Text:      truncate(b.String(), 4000),
			Rationale: fmt.Sprintf("derived from %s; rank %d; score %.4f", parent.ID, i+1, parent.Score),
		})
	}
	return proposals
}

func sanitize(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func sanitizeList(items []string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		if text := sanitize(item); text != "" {
			out = append(out, text)
		}
	}
	return out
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
