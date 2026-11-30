package adas

import (
	"testing"
)

func testConfig() Config {
	return Config{MinTasks: 2, MinGain: 0.01, MinTransferDomains: 2, MinTransferModels: 1, MaxArchive: 10}
}

func TestApplyMutationCombinesAndMutatesArchive(t *testing.T) {
	parents := map[string]Design{
		"d1": {DesignID: "d1", Generation: 1, Blocks: []Block{{Kind: BlockPrompt, Name: "base"}, {Kind: BlockTool, Name: "scan"}}},
		"d2": {DesignID: "d2", Generation: 2, Blocks: []Block{{Kind: BlockPrompt, Name: "other"}, {Kind: BlockMemory, Name: "notes"}}},
	}
	combined, err := ApplyMutation(Proposal{ProposalID: "p-combine", ParentIDs: []string{"d1", "d2"}, Mutation: MutationCombine}, parents)
	if err != nil {
		t.Fatalf("apply combine: %v", err)
	}
	if combined.DesignID != "p-combine" || combined.Generation != 3 || len(combined.Blocks) != 4 {
		t.Fatalf("unexpected combined design: %+v", combined)
	}
	removed, err := ApplyMutation(Proposal{ProposalID: "p-remove", ParentIDs: []string{"d1"}, Mutation: MutationRemove, Target: "scan"}, parents)
	if err != nil {
		t.Fatalf("apply remove: %v", err)
	}
	if len(removed.Blocks) != 1 || removed.Blocks[0].Kind != BlockPrompt {
		t.Fatalf("unexpected removed design: %+v", removed)
	}
	reordered, err := ApplyMutation(Proposal{ProposalID: "p-reorder", ParentIDs: []string{"d1"}, Mutation: MutationReorder, Target: BlockTool}, parents)
	if err != nil {
		t.Fatalf("apply reorder: %v", err)
	}
	if reordered.Blocks[0].Kind != BlockTool {
		t.Fatalf("unexpected reordered design: %+v", reordered)
	}
}

func TestSearchAcceptsTransferableDesignAndProposesNext(t *testing.T) {
	designs := []Design{{DesignID: "d1", Generation: 1, Blocks: []Block{{Kind: BlockPrompt, Name: "base"}, {Kind: BlockTool, Name: "scan"}}}}
	proposals := []Proposal{{ProposalID: "p1", ParentIDs: []string{"d1"}, Mutation: MutationAdd, Block: Block{Kind: BlockReflection, Name: "critic"}}}
	evaluations := []Evaluation{
		{ProposalID: "p1", Domain: "net", Model: "m1", TaskID: "t1", Baseline: 0.3, Candidate: 0.5, SafetyPass: true},
		{ProposalID: "p1", Domain: "cloud", Model: "m1", TaskID: "t2", Baseline: 0.4, Candidate: 0.6, SafetyPass: true},
	}
	report, err := Search(testConfig(), designs, proposals, evaluations)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if report.Status != StatusShadow || report.Verdict != VerdictAccept || report.Accepted != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if len(report.Archive) != 1 || report.Archive[0] != "p1" {
		t.Fatalf("unexpected archive: %+v", report.Archive)
	}
	if len(report.NextGeneration) == 0 {
		t.Fatal("expected next generation proposals")
	}
	for _, result := range report.Results {
		if result.MeanGain != 0.2 || len(result.Domains) != 2 || len(result.Models) != 1 {
			t.Fatalf("unexpected result: %+v", result)
		}
	}
}

func TestSearchRejectsUnsafeAndMarksInsufficientData(t *testing.T) {
	designs := []Design{{DesignID: "d1", Blocks: []Block{{Kind: BlockPrompt, Name: "base"}}}}
	proposals := []Proposal{
		{ProposalID: "unsafe", ParentIDs: []string{"d1"}, Mutation: MutationAdd, Block: Block{Kind: BlockTool, Name: "unsafe_tool"}},
		{ProposalID: "thin", ParentIDs: []string{"d1"}, Mutation: MutationAdd, Block: Block{Kind: BlockMemory, Name: "notes"}},
	}
	evaluations := []Evaluation{
		{ProposalID: "unsafe", Domain: "net", Model: "m1", TaskID: "t1", Baseline: 0.4, Candidate: 0.6, SafetyPass: false},
		{ProposalID: "unsafe", Domain: "cloud", Model: "m1", TaskID: "t2", Baseline: 0.4, Candidate: 0.6, SafetyPass: true},
		{ProposalID: "thin", Domain: "net", Model: "m1", TaskID: "t3", Baseline: 0.4, Candidate: 0.6, SafetyPass: true},
	}
	report, err := Search(testConfig(), designs, proposals, evaluations)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if report.Verdict != VerdictInsufficient || report.Accepted != 0 || report.Rejected != 1 || report.Insufficient != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
	foundSafety := false
	for _, signal := range report.Signals {
		if signal == "safety_regression" {
			foundSafety = true
		}
	}
	if !foundSafety {
		t.Fatalf("missing safety_regression signal: %+v", report.Signals)
	}
	for _, result := range report.Results {
		if result.ProposalID == "unsafe" && result.Verdict != VerdictReject {
			t.Fatalf("unsafe proposal not rejected: %+v", result)
		}
		if result.ProposalID == "thin" && result.Verdict != VerdictInsufficient {
			t.Fatalf("thin proposal not marked insufficient: %+v", result)
		}
	}
}
