package db

import (
	"errors"
	"testing"
)

// The conversation-keyed layer of the agent path (issue 89): writes go through the conversation, a run saves one
// result, a run ends once, and the detector's conversation cannot be created except with a run.
func TestFindingDetectionAgentConversationLayer(t *testing.T) {
	x := newDetLayer(t, "detagent")
	f := x.finding()
	run, conv, created, err := x.d.CreateFindingDetection(x.ctx, CreateDetectionInput{FindingID: f, Path: "agent"})
	if err != nil || !created || conv == nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := x.d.CreateConversation(FindingDetectionAgentKey, "x", nil); !errors.Is(err, ErrDetectionConversationRefused) {
		t.Errorf("CreateConversation: %v", err)
	}
	// a pending run takes no write; it must be started first.
	if _, err := x.d.RecordAgentDetectionRule(x.ctx, conv.ID, sigmaRule("early")); err == nil {
		t.Error("a pending run took a rule")
	}
	if ok, err := x.d.StartAgentDetection(x.ctx, run.ID); err != nil || !ok {
		t.Fatalf("start: %t %v", ok, err)
	}
	if ok, _ := x.d.StartAgentDetection(x.ctx, run.ID); ok {
		t.Error("a running run started twice")
	}
	got, _, err := x.d.FindingDetectionForConversation(x.ctx, conv.ID)
	if err != nil || got == nil || got.ID != run.ID {
		t.Fatalf("run of the conversation: %+v %v", got, err)
	}
	if other, _, _ := x.d.FindingDetectionForConversation(x.ctx, conv.ID+99999); other != nil {
		t.Error("another conversation resolved a run")
	}
	if _, err := x.d.RecordAgentDetectionRule(x.ctx, conv.ID, sigmaRule("mine")); err != nil {
		t.Fatal(err)
	}
	if _, err := x.d.RecordAgentDetectionRule(x.ctx, conv.ID+99999, sigmaRule("foreign")); !errors.Is(err, ErrDetectionNoRun) {
		t.Errorf("foreign conversation: %v", err)
	}
	// one result per run: the same text again is a no-op, another is refused.
	if err := x.d.RecordAgentDetectionResult(x.ctx, conv.ID, "first"); err != nil {
		t.Fatal(err)
	}
	if err := x.d.RecordAgentDetectionResult(x.ctx, conv.ID, "first"); err != nil {
		t.Errorf("identical retry: %v", err)
	}
	if err := x.d.RecordAgentDetectionResult(x.ctx, conv.ID, "second"); !errors.Is(err, ErrDetectionResultRecorded) {
		t.Errorf("second result: %v", err)
	}
	if err := x.d.RecordAgentDetectionResult(x.ctx, conv.ID, "  "); err == nil {
		t.Error("empty result accepted")
	}
	if err := x.d.FinishAgentDetection(x.ctx, run.ID, AgentDetectionFinish{Status: "completed", Outcome: "partial"}); err != nil {
		t.Fatal(err)
	}
	// a sealed run is left alone by a replay, and takes no write.
	if err := x.d.FinishAgentDetection(x.ctx, run.ID, AgentDetectionFinish{Status: "failed", EndCode: "agent_error", Error: "late"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := x.d.GetFindingDetection(x.ctx, run.ID); got.Status != "completed" || got.Outcome != "partial" {
		t.Errorf("after the replay: %+v", got)
	}
	if err := x.d.RecordAgentDetectionResult(x.ctx, conv.ID, "third"); err == nil {
		t.Error("a sealed run took a result")
	}
}

// A completed turn without a saved result ends failed; a stop clears any outcome.
func TestFindingDetectionAgentFinishWithoutResult(t *testing.T) {
	x := newDetLayer(t, "detagentfin")
	for name, f := range map[string]AgentDetectionFinish{
		"no result": {Status: "completed", Outcome: "partial"},
		"stopped":   {Status: "stopped", EndCode: "stopped", Error: "stopped", Outcome: ""},
	} {
		fid := x.finding()
		run, conv, _, err := x.d.CreateFindingDetection(x.ctx, CreateDetectionInput{FindingID: fid, Path: "agent"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := x.d.StartAgentDetection(x.ctx, run.ID); err != nil {
			t.Fatal(err)
		}
		if name == "stopped" {
			_ = x.d.RecordAgentDetectionResult(x.ctx, conv.ID, "staged")
		}
		if err := x.d.FinishAgentDetection(x.ctx, run.ID, f); err != nil {
			t.Fatal(name, err)
		}
		got, _ := x.d.GetFindingDetection(x.ctx, run.ID)
		switch name {
		case "no result":
			if got.Status != "failed" || got.EndCode != "no_result" || got.Outcome != "" {
				t.Errorf("%s: %+v", name, got)
			}
		default:
			if got.Status != "stopped" || got.Outcome != "" {
				t.Errorf("%s: %+v", name, got)
			}
		}
	}
}
