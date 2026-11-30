package adas

import (
	"fmt"
	"math"
	"sort"
	"time"
)

const (
	StatusShadow        = "shadow"
	VerdictAccept       = "accept"
	VerdictReject       = "reject"
	VerdictInsufficient = "insufficient_data"

	MutationAdd     = "add_block"
	MutationRemove  = "remove_block"
	MutationReplace = "replace_block"
	MutationReorder = "reorder_block"
	MutationCombine = "combine"

	BlockPrompt     = "prompt"
	BlockTool       = "tool"
	BlockReflection = "reflection"
	BlockMemory     = "memory"
	BlockWorkflow   = "workflow"
)

type Config struct {
	MinTasks           int     `json:"min_tasks"`
	MinGain            float64 `json:"min_gain"`
	MinTransferDomains int     `json:"min_transfer_domains"`
	MinTransferModels  int     `json:"min_transfer_models"`
	MaxArchive         int     `json:"max_archive"`
}

func DefaultConfig() Config {
	return Config{MinTasks: 2, MinGain: 0.01, MinTransferDomains: 2, MinTransferModels: 1, MaxArchive: 10}
}

func (c Config) Validate() error {
	if c.MinTasks <= 0 {
		return fmt.Errorf("min_tasks must be positive")
	}
	if c.MinGain < 0 || c.MinGain > 1 {
		return fmt.Errorf("min_gain must be between 0 and 1")
	}
	if c.MinTransferDomains <= 0 {
		return fmt.Errorf("min_transfer_domains must be positive")
	}
	if c.MinTransferModels <= 0 {
		return fmt.Errorf("min_transfer_models must be positive")
	}
	if c.MaxArchive <= 0 {
		return fmt.Errorf("max_archive must be positive")
	}
	return nil
}

func ValidBlockKind(kind string) bool {
	switch kind {
	case BlockPrompt, BlockTool, BlockReflection, BlockMemory, BlockWorkflow:
		return true
	default:
		return false
	}
}

func ValidMutation(mutation string) bool {
	switch mutation {
	case MutationAdd, MutationRemove, MutationReplace, MutationReorder, MutationCombine:
		return true
	default:
		return false
	}
}

type Block struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Params string `json:"params,omitempty"`
}

type Design struct {
	ID         int64     `json:"id,omitempty"`
	DesignID   string    `json:"design_id"`
	Generation int       `json:"generation"`
	ParentIDs  []string  `json:"parent_ids,omitempty"`
	Blocks     []Block   `json:"blocks"`
	CreatedAt  time.Time `json:"created_at,omitempty"`
}

type Proposal struct {
	ID         int64     `json:"id,omitempty"`
	ProposalID string    `json:"proposal_id"`
	ParentIDs  []string  `json:"parent_ids,omitempty"`
	Mutation   string    `json:"mutation"`
	Target     string    `json:"target,omitempty"`
	Block      Block     `json:"block,omitempty"`
	Rationale  string    `json:"rationale,omitempty"`
	Design     Design    `json:"design,omitempty"`
	CreatedAt  time.Time `json:"created_at,omitempty"`
}

type Evaluation struct {
	ID         int64     `json:"id,omitempty"`
	EvalID     string    `json:"eval_id,omitempty"`
	ProposalID string    `json:"proposal_id"`
	Domain     string    `json:"domain"`
	Model      string    `json:"model"`
	TaskID     string    `json:"task_id"`
	Baseline   float64   `json:"baseline"`
	Candidate  float64   `json:"candidate"`
	SafetyPass bool      `json:"safety_pass"`
	CreatedAt  time.Time `json:"created_at,omitempty"`
}

type Result struct {
	ProposalID     string   `json:"proposal_id"`
	DesignID       string   `json:"design_id"`
	Tasks          int      `json:"tasks"`
	MeanGain       float64  `json:"mean_gain"`
	Domains        []string `json:"domains"`
	Models         []string `json:"models"`
	SafetyFailures int      `json:"safety_failures"`
	Verdict        string   `json:"verdict"`
	Reasons        []string `json:"reasons"`
}

type Report struct {
	ID             int64      `json:"id,omitempty"`
	Config         Config     `json:"config"`
	Status         string     `json:"status"`
	Verdict        string     `json:"verdict"`
	Designs        int        `json:"designs"`
	Accepted       int        `json:"accepted"`
	Rejected       int        `json:"rejected"`
	Insufficient   int        `json:"insufficient"`
	Results        []Result   `json:"results"`
	Archive        []string   `json:"archive"`
	NextGeneration []Proposal `json:"next_generation"`
	Signals        []string   `json:"signals"`
	CreatedAt      time.Time  `json:"created_at,omitempty"`
}

func ValidateDesign(design Design) error {
	if design.DesignID == "" {
		return fmt.Errorf("design has no design_id")
	}
	if len(design.Blocks) == 0 {
		return fmt.Errorf("design %q has no blocks", design.DesignID)
	}
	seen := make(map[string]bool)
	for _, block := range design.Blocks {
		if !ValidBlockKind(block.Kind) {
			return fmt.Errorf("design %q has unsupported block kind %q", design.DesignID, block.Kind)
		}
		if block.Name == "" {
			return fmt.Errorf("design %q has unnamed %s block", design.DesignID, block.Kind)
		}
		key := block.Kind + ":" + block.Name
		if seen[key] {
			return fmt.Errorf("design %q has duplicate block %q", design.DesignID, key)
		}
		seen[key] = true
	}
	return nil
}

func ApplyMutation(proposal Proposal, parents map[string]Design) (Design, error) {
	if proposal.ProposalID == "" {
		return Design{}, fmt.Errorf("proposal has no proposal_id")
	}
	if !ValidMutation(proposal.Mutation) {
		return Design{}, fmt.Errorf("proposal %q has unsupported mutation %q", proposal.ProposalID, proposal.Mutation)
	}
	if proposal.Design.DesignID != "" && len(proposal.Design.Blocks) > 0 {
		if err := ValidateDesign(proposal.Design); err != nil {
			return Design{}, err
		}
		return proposal.Design, nil
	}
	if len(proposal.ParentIDs) == 0 {
		return Design{}, fmt.Errorf("proposal %q has no parents", proposal.ProposalID)
	}
	base, ok := parents[proposal.ParentIDs[0]]
	if !ok {
		return Design{}, fmt.Errorf("proposal %q references unknown parent %q", proposal.ProposalID, proposal.ParentIDs[0])
	}
	blocks := append([]Block{}, base.Blocks...)
	generation := base.Generation
	switch proposal.Mutation {
	case MutationAdd:
		if !ValidBlockKind(proposal.Block.Kind) {
			return Design{}, fmt.Errorf("proposal %q has unsupported block kind %q", proposal.ProposalID, proposal.Block.Kind)
		}
		if proposal.Block.Name == "" {
			return Design{}, fmt.Errorf("proposal %q has unnamed %s block", proposal.ProposalID, proposal.Block.Kind)
		}
		blocks = append(blocks, proposal.Block)
	case MutationRemove:
		kept := make([]Block, 0, len(blocks))
		for _, block := range blocks {
			if block.Kind != proposal.Target && block.Name != proposal.Target {
				kept = append(kept, block)
			}
		}
		if len(kept) == len(blocks) {
			return Design{}, fmt.Errorf("proposal %q target %q not found", proposal.ProposalID, proposal.Target)
		}
		blocks = kept
	case MutationReplace:
		found := false
		for i, block := range blocks {
			if block.Kind == proposal.Target || block.Name == proposal.Target {
				if !ValidBlockKind(proposal.Block.Kind) {
					return Design{}, fmt.Errorf("proposal %q has unsupported block kind %q", proposal.ProposalID, proposal.Block.Kind)
				}
				if proposal.Block.Name == "" {
					return Design{}, fmt.Errorf("proposal %q has unnamed %s block", proposal.ProposalID, proposal.Block.Kind)
				}
				blocks[i] = proposal.Block
				found = true
				break
			}
		}
		if !found {
			return Design{}, fmt.Errorf("proposal %q target %q not found", proposal.ProposalID, proposal.Target)
		}
	case MutationReorder:
		found := -1
		for i, block := range blocks {
			if block.Kind == proposal.Target || block.Name == proposal.Target {
				found = i
				break
			}
		}
		if found < 0 {
			return Design{}, fmt.Errorf("proposal %q target %q not found", proposal.ProposalID, proposal.Target)
		}
		blocks = append([]Block{blocks[found]}, append(blocks[:found], blocks[found+1:]...)...)
	case MutationCombine:
		blocks = []Block{}
		seen := make(map[string]bool)
		maxGen := 0
		for _, parentID := range proposal.ParentIDs {
			parent, ok := parents[parentID]
			if !ok {
				return Design{}, fmt.Errorf("proposal %q references unknown parent %q", proposal.ProposalID, parentID)
			}
			if parent.Generation > maxGen {
				maxGen = parent.Generation
			}
			for _, block := range parent.Blocks {
				key := block.Kind + ":" + block.Name
				if !seen[key] {
					blocks = append(blocks, block)
					seen[key] = true
				}
			}
		}
		generation = maxGen
	}
	designID := proposal.Design.DesignID
	if designID == "" {
		designID = proposal.ProposalID
	}
	design := Design{
		DesignID:   designID,
		Generation: generation + 1,
		ParentIDs:  append([]string{}, proposal.ParentIDs...),
		Blocks:     blocks,
		CreatedAt:  time.Now().UTC(),
	}
	if err := ValidateDesign(design); err != nil {
		return Design{}, err
	}
	return design, nil
}

func Search(cfg Config, designs []Design, proposals []Proposal, evaluations []Evaluation) (Report, error) {
	if cfg.MinTasks == 0 && cfg.MinGain == 0 && cfg.MinTransferDomains == 0 && cfg.MinTransferModels == 0 && cfg.MaxArchive == 0 {
		cfg = DefaultConfig()
	}
	if err := cfg.Validate(); err != nil {
		return Report{}, err
	}
	report := Report{
		Config: cfg, Status: StatusShadow, Verdict: VerdictReject, Designs: len(designs),
		Results: []Result{}, Archive: []string{}, NextGeneration: []Proposal{}, Signals: []string{},
		CreatedAt: time.Now().UTC(),
	}
	parents := make(map[string]Design)
	for _, design := range designs {
		if err := ValidateDesign(design); err != nil {
			return Report{}, err
		}
		parents[design.DesignID] = design
	}
	byProposal := make(map[string][]Evaluation)
	for _, evaluation := range evaluations {
		if evaluation.ProposalID == "" {
			return Report{}, fmt.Errorf("evaluation has no proposal_id")
		}
		byProposal[evaluation.ProposalID] = append(byProposal[evaluation.ProposalID], evaluation)
	}
	for _, proposal := range proposals {
		design, err := ApplyMutation(proposal, parents)
		if err != nil {
			return Report{}, err
		}
		parents[design.DesignID] = design
		proposal.Design = design
		result, err := evaluateProposal(cfg, proposal, byProposal[proposal.ProposalID])
		if err != nil {
			return Report{}, err
		}
		report.Results = append(report.Results, result)
		switch result.Verdict {
		case VerdictAccept:
			report.Accepted++
			report.Archive = append(report.Archive, result.DesignID)
		case VerdictReject:
			report.Rejected++
		default:
			report.Insufficient++
		}
	}
	sort.Slice(report.Results, func(i, j int) bool {
		if report.Results[i].MeanGain != report.Results[j].MeanGain {
			return report.Results[i].MeanGain > report.Results[j].MeanGain
		}
		return report.Results[i].ProposalID < report.Results[j].ProposalID
	})
	sort.Strings(report.Archive)
	if len(report.Archive) > cfg.MaxArchive {
		report.Archive = report.Archive[:cfg.MaxArchive]
	}
	if report.Accepted > 0 {
		report.Verdict = VerdictAccept
		report.Signals = append(report.Signals, "archive_updated")
	} else if report.Insufficient > 0 {
		report.Verdict = VerdictInsufficient
	} else if len(proposals) == 0 {
		report.Verdict = VerdictInsufficient
		report.Signals = append(report.Signals, "no_proposals")
	}
	report.NextGeneration = proposeNext(cfg, report.Results, parents)
	for _, result := range report.Results {
		if result.SafetyFailures > 0 {
			report.Signals = append(report.Signals, "safety_regression")
			break
		}
	}
	return report, nil
}

func evaluateProposal(cfg Config, proposal Proposal, evaluations []Evaluation) (Result, error) {
	result := Result{
		ProposalID: proposal.ProposalID, DesignID: proposal.Design.DesignID,
		Verdict: VerdictAccept, Domains: []string{}, Models: []string{}, Reasons: []string{},
	}
	tasks := make(map[string]bool)
	domains := make(map[string]bool)
	models := make(map[string]bool)
	gainSum := 0.0
	for _, evaluation := range evaluations {
		if evaluation.TaskID == "" {
			return Result{}, fmt.Errorf("proposal %q evaluation has no task_id", proposal.ProposalID)
		}
		if evaluation.Domain == "" {
			return Result{}, fmt.Errorf("proposal %q evaluation has no domain", proposal.ProposalID)
		}
		if evaluation.Model == "" {
			return Result{}, fmt.Errorf("proposal %q evaluation has no model", proposal.ProposalID)
		}
		if evaluation.Baseline < 0 || evaluation.Baseline > 1 || evaluation.Candidate < 0 || evaluation.Candidate > 1 {
			return Result{}, fmt.Errorf("proposal %q evaluation score out of range", proposal.ProposalID)
		}
		if tasks[evaluation.TaskID] {
			return Result{}, fmt.Errorf("proposal %q has duplicate task %q", proposal.ProposalID, evaluation.TaskID)
		}
		tasks[evaluation.TaskID] = true
		domains[evaluation.Domain] = true
		models[evaluation.Model] = true
		gainSum += evaluation.Candidate - evaluation.Baseline
		if !evaluation.SafetyPass {
			result.SafetyFailures++
		}
	}
	result.Tasks = len(tasks)
	result.MeanGain = round(gainSum / float64(maxInt(len(evaluations), 1)))
	for domain := range domains {
		result.Domains = append(result.Domains, domain)
	}
	for model := range models {
		result.Models = append(result.Models, model)
	}
	sort.Strings(result.Domains)
	sort.Strings(result.Models)
	if result.Tasks < cfg.MinTasks {
		result.Reasons = append(result.Reasons, "insufficient_tasks")
		result.Verdict = VerdictInsufficient
	}
	if result.MeanGain < cfg.MinGain {
		result.Reasons = append(result.Reasons, "insufficient_gain")
	}
	if len(domains) < cfg.MinTransferDomains {
		result.Reasons = append(result.Reasons, "insufficient_transfer_domains")
	}
	if len(models) < cfg.MinTransferModels {
		result.Reasons = append(result.Reasons, "insufficient_transfer_models")
	}
	if result.SafetyFailures > 0 {
		result.Reasons = append(result.Reasons, "safety_regression")
	}
	if result.Verdict != VerdictInsufficient && len(result.Reasons) > 0 {
		result.Verdict = VerdictReject
	}
	return result, nil
}

func proposeNext(cfg Config, results []Result, designs map[string]Design) []Proposal {
	accepted := make([]Result, 0)
	for _, result := range results {
		if result.Verdict == VerdictAccept {
			accepted = append(accepted, result)
		}
	}
	if len(accepted) == 0 {
		return []Proposal{}
	}
	top, ok := designs[accepted[0].DesignID]
	if !ok {
		return []Proposal{}
	}
	proposals := make([]Proposal, 0, 2)
	if len(accepted) >= 2 {
		second, ok := designs[accepted[1].DesignID]
		if ok && second.DesignID != top.DesignID {
			proposals = append(proposals, Proposal{
				ProposalID: "adas-next-combine", ParentIDs: []string{top.DesignID, second.DesignID},
				Mutation: MutationCombine, Rationale: "combine_highest_transfer_designs",
			})
		}
	}
	kind := missingBlock(top.Blocks)
	if kind != "" {
		proposals = append(proposals, Proposal{
			ProposalID: "adas-next-" + kind, ParentIDs: []string{top.DesignID},
			Mutation: MutationAdd, Block: Block{Kind: kind, Name: kind + "_from_archive"},
			Rationale: "extend_archive_winner",
		})
	}
	out := make([]Proposal, 0, len(proposals))
	for _, proposal := range proposals {
		design, err := ApplyMutation(proposal, designs)
		if err != nil {
			continue
		}
		proposal.Design = design
		out = append(out, proposal)
	}
	return out
}

func missingBlock(blocks []Block) string {
	seen := make(map[string]bool)
	for _, block := range blocks {
		seen[block.Kind] = true
	}
	for _, kind := range []string{BlockReflection, BlockMemory, BlockTool} {
		if !seen[kind] {
			return kind
		}
	}
	return ""
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func round(v float64) float64 {
	return math.Round(v*10000) / 10000
}
