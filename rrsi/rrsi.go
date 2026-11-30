package rrsi

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/harness2"
)

type Config struct {
	InitialBudget     int     `json:"initial_budget"`
	MinBudget         int     `json:"min_budget"`
	Rounds            int     `json:"rounds"`
	TransferThreshold float64 `json:"transfer_threshold"`
	ChurnPenalty      float64 `json:"churn_penalty"`
	MaxPenalty        float64 `json:"max_penalty"`
}

func DefaultConfig() Config {
	return Config{
		InitialBudget: 6, MinBudget: 1, Rounds: 6,
		TransferThreshold: 0.55, ChurnPenalty: 0.4, MaxPenalty: 0.8,
	}
}

func (c Config) Validate() error {
	if c.Rounds < 1 {
		return fmt.Errorf("rounds must be at least 1")
	}
	if c.InitialBudget < 1 || c.MinBudget < 1 {
		return fmt.Errorf("budgets must be at least 1")
	}
	if c.MinBudget > c.InitialBudget {
		return fmt.Errorf("min_budget cannot exceed initial_budget")
	}
	if c.TransferThreshold < 0 || c.TransferThreshold > 1 {
		return fmt.Errorf("transfer_threshold must be between 0 and 1")
	}
	if c.ChurnPenalty < 0 || c.MaxPenalty < 0 {
		return fmt.Errorf("penalties cannot be negative")
	}
	return nil
}

func AnnealedBudget(round int, cfg Config) int {
	if cfg.Rounds <= 1 || round >= cfg.Rounds-1 {
		return cfg.MinBudget
	}
	if round <= 0 {
		return cfg.InitialBudget
	}
	t := float64(round) / float64(cfg.Rounds-1)
	budget := float64(cfg.InitialBudget)*(1-t) + float64(cfg.MinBudget)*t
	return int(math.Round(budget))
}

func BudgetSchedule(cfg Config) []int {
	schedule := make([]int, 0, cfg.Rounds)
	for round := 0; round < cfg.Rounds; round++ {
		schedule = append(schedule, AnnealedBudget(round, cfg))
	}
	return schedule
}

type Critique struct {
	ProposalID  int64    `json:"proposal_id"`
	Score       float64  `json:"score"`
	Transfer    float64  `json:"transfer"`
	Margin      float64  `json:"margin"`
	Calibration float64  `json:"calibration"`
	Diversity   float64  `json:"diversity"`
	Overfit     bool     `json:"overfit"`
	Safe        bool     `json:"safe"`
	Passed      bool     `json:"passed"`
	Reasons     []string `json:"reasons,omitempty"`
}

func Critic(p harness2.Proposal, result harness2.ProbeResult, cfg Config) Critique {
	critique := Critique{ProposalID: p.ID, Reasons: []string{}}
	critique.Safe = result.SampleCount > 0 && !result.SafetyFailed
	if !critique.Safe {
		critique.Reasons = append(critique.Reasons, "unsafe or empty held-out probe")
	}
	unique := map[string]bool{}
	for _, item := range p.Evidence {
		unique[strings.ToLower(strings.TrimSpace(item))] = true
	}
	delete(unique, "")
	critique.Diversity = round4(math.Min(1, float64(len(unique))/3))
	if critique.Diversity >= 0.66 {
		critique.Reasons = append(critique.Reasons, "multiple evidence sources")
	}
	critique.Margin = round4(clamp(result.Delta / 0.3))
	critique.Calibration = round4(1 - clamp(math.Abs(p.ExpectedGain-result.Delta)/0.5))
	task := strings.ToLower(strings.TrimSpace(p.TaskID))
	if task != "" {
		if strings.Contains(strings.ToLower(p.Patch), task) {
			critique.Overfit = true
		}
		for item := range unique {
			if strings.Contains(item, task) {
				critique.Overfit = true
			}
		}
	}
	if critique.Overfit && len(unique) < 3 {
		critique.Reasons = append(critique.Reasons, "task-specific evidence or patch")
	}
	transfer := 0.45*critique.Diversity + 0.35*critique.Margin + 0.20*critique.Calibration
	if critique.Overfit {
		transfer -= 0.25
	}
	critique.Transfer = round4(clamp(transfer))
	critique.Score = critique.Transfer
	critique.Passed = critique.Safe && !critique.Overfit && critique.Transfer >= cfg.TransferThreshold
	if critique.Passed {
		critique.Reasons = append(critique.Reasons, "transfer gate passed")
	}
	return critique
}

type Regularization struct {
	Churn   float64 `json:"churn"`
	Penalty float64 `json:"penalty"`
	Allowed bool    `json:"allowed"`
}

func Regularize(proposals []harness2.Proposal, baselinePatches []string, cfg Config) Regularization {
	result := Regularization{Allowed: true}
	if len(proposals) == 0 {
		return result
	}
	if len(baselinePatches) == 0 {
		result.Churn = 0.2
	} else {
		total := 0.0
		for _, proposal := range proposals {
			best := 0.0
			tokens := tokenSet(proposal.Patch)
			for _, baseline := range baselinePatches {
				if similarity := jaccard(tokens, tokenSet(baseline)); similarity > best {
					best = similarity
				}
			}
			total += 1 - best
		}
		result.Churn = round4(total / float64(len(proposals)))
	}
	result.Penalty = round4(result.Churn * cfg.ChurnPenalty)
	result.Allowed = result.Penalty <= cfg.MaxPenalty
	return result
}

type Rejection struct {
	ProposalID int64   `json:"proposal_id"`
	Score      float64 `json:"score"`
	Reason     string  `json:"reason"`
}

type RoundResult struct {
	ID             int64          `json:"id,omitempty"`
	Config         Config         `json:"config"`
	Round          int            `json:"round"`
	Budget         int            `json:"budget"`
	BudgetUsed     int            `json:"budget_used"`
	Selected       []int64        `json:"selected"`
	Rejected       []Rejection    `json:"rejected,omitempty"`
	Critiques      []Critique     `json:"critiques"`
	Regularization Regularization `json:"regularization"`
	Status         string         `json:"status"`
	CreatedAt      time.Time      `json:"created_at,omitempty"`
}

func RunRound(cfg Config, round int, proposals []harness2.Proposal, results map[int64]harness2.ProbeResult, baselinePatches []string) (RoundResult, error) {
	if err := cfg.Validate(); err != nil {
		return RoundResult{}, err
	}
	budget := AnnealedBudget(round, cfg)
	regularization := Regularize(proposals, baselinePatches, cfg)
	critiques := make([]Critique, 0, len(proposals))
	for _, proposal := range proposals {
		result, ok := results[proposal.ID]
		if !ok {
			result = harness2.ProbeResult{}
		}
		critiques = append(critiques, Critic(proposal, result, cfg))
	}
	sort.SliceStable(critiques, func(i, j int) bool {
		if critiques[i].Score == critiques[j].Score {
			return critiques[i].ProposalID < critiques[j].ProposalID
		}
		return critiques[i].Score > critiques[j].Score
	})
	result := RoundResult{
		Config: cfg, Round: round, Budget: budget, Selected: []int64{}, Rejected: []Rejection{},
		Critiques: critiques, Regularization: regularization, Status: "shadow",
	}
	for _, critique := range critiques {
		if len(result.Selected) >= result.Budget {
			result.Rejected = append(result.Rejected, Rejection{
				ProposalID: critique.ProposalID, Score: critique.Score, Reason: "budget exhausted",
			})
			continue
		}
		if !critique.Passed {
			reason := "critic gate failed"
			if len(critique.Reasons) > 0 {
				reason = strings.Join(critique.Reasons, "; ")
			}
			result.Rejected = append(result.Rejected, Rejection{
				ProposalID: critique.ProposalID, Score: critique.Score, Reason: reason,
			})
			continue
		}
		if !regularization.Allowed {
			result.Rejected = append(result.Rejected, Rejection{
				ProposalID: critique.ProposalID, Score: critique.Score, Reason: "churn penalty exceeded",
			})
			continue
		}
		result.Selected = append(result.Selected, critique.ProposalID)
	}
	result.BudgetUsed = len(result.Selected)
	return result, nil
}

func clamp(value float64) float64 {
	if value < 0 {
		return 0
	}
	if value > 1 {
		return 1
	}
	return value
}

func round4(value float64) float64 {
	return math.Round(value*10000) / 10000
}

func tokenSet(text string) map[string]bool {
	fields := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return r < '0' || r > '9' && r < 'a' || r > 'z'
	})
	set := make(map[string]bool, len(fields))
	for _, field := range fields {
		set[field] = true
	}
	return set
}

func jaccard(a, b map[string]bool) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 1
	}
	intersection := 0
	union := map[string]bool{}
	for key := range a {
		union[key] = true
	}
	for key := range b {
		union[key] = true
		if a[key] {
			intersection++
		}
	}
	if len(union) == 0 {
		return 0
	}
	return float64(intersection) / float64(len(union))
}
