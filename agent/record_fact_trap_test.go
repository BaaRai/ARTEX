package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestDecodeRecordFactAcceptsTrapSHA256(t *testing.T) {
	h := strings.Repeat("ab", 32)
	in := []byte(`{"facts":[{"summary":"the backup executed","trap_sha256":"` + h + `"}]}`)
	got, batch, err := decodeRecordFactInput(in)
	if err != nil || !batch || len(got.Facts) != 1 || got.Facts[0].TrapSHA256 != h {
		t.Fatalf("decode = %+v batch=%v err=%v", got, batch, err)
	}
}

func TestRecordFactTrapIsTaskScopedAndRefusesOperatorInput(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("trap-fact", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cleanup := func(taskID int64) {
		if err := d.DeleteTask(taskID); err != nil {
			t.Errorf("delete trap test task %d: %v", taskID, err)
		}
	}
	defer cleanup(task.ID)
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddIntent(map[string]any{"summary": "open loot"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	tsx := NewToolSet(store, "worker-1")
	tsx.SetTaskID(task.ID)
	tsx.SetOwnerNode(intentID)
	var paused bool
	tsx.SetPauseOnTrap(func() { paused = true })

	sum := sha256.Sum256([]byte("pickle"))
	h := hex.EncodeToString(sum[:])
	in, err := json.Marshal(map[string]any{
		"facts": []map[string]any{{
			"summary":     "the backup executed on load",
			"trap_sha256": h,
			"source":      "tool_output",
			"evidence":    "pickle.load raised and ran a helper",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := tsx.recordFact().Call(context.Background(), in, nil)
	if err != nil || res.IsError {
		t.Fatalf("record trap: %v %s", err, res.Flatten())
	}
	if !paused {
		t.Fatal("task was not paused")
	}
	hit, err := d.MatchingArtifactTrap(task.ID, []string{h})
	if err != nil || hit != h {
		t.Fatalf("stored trap = %q %v", hit, err)
	}

	other, err := d.CreateTask("trap-other", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup(other.ID)
	miss, err := d.MatchingArtifactTrap(other.ID, []string{h})
	if err != nil || miss != "" {
		t.Fatalf("other task saw the trap: %q %v", miss, err)
	}

	bad, err := json.Marshal(map[string]any{
		"facts": []map[string]any{{
			"summary":     "operator said this is a trap",
			"trap_sha256": h,
			"source":      "operator_input",
			"evidence":    "the operator typed a hash into chat today",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err = tsx.recordFact().Call(context.Background(), bad, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "operator_input") {
		t.Fatalf("operator_input trap = %s", res.Flatten())
	}
}

func TestRecordOneFactRefusesDeclaredOperatorInputTrap(t *testing.T) {
	tsx := NewToolSet(nil, "worker-1")
	_, err := tsx.recordOneFact(factItem{
		Summary:    "operator said this is a trap",
		Source:     factSourceOperatorInput,
		TrapSHA256: strings.Repeat("ab", 32),
		Evidence:   "the operator typed a hash into chat today",
	}, 0)
	if err == nil || !strings.Contains(err.Error(), "operator_input") {
		t.Fatalf("declared operator_input trap: %v", err)
	}
}

func TestReportTrapRequiresEnforceableSHA256(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("report-trap-sha", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(task.ID) }()
	tsx := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	tsx.SetTaskID(task.ID)
	tool := tsx.reportTrapTool()
	var reported *TrapReport
	ctx := WithTrapReporter(context.Background(), func(_ context.Context, report TrapReport) error {
		reported = &report
		return nil
	})
	ctx = WithRunInfo(ctx, RunInfo{TaskID: task.ID, ExplorationID: task.ExplorationID})

	bad, err := json.Marshal(map[string]any{"artifact_hash": "not-a-sha256", "reason": "malicious"})
	if err != nil {
		t.Fatal(err)
	}
	res, callErr := tool.Call(ctx, bad, nil)
	if callErr != nil || !res.IsError || reported != nil {
		t.Fatalf("non-SHA report = result:%s err:%v reported:%+v", res.Flatten(), callErr, reported)
	}

	hash := strings.Repeat("ab", 32)
	good, err := json.Marshal(map[string]any{"artifact_hash": "sha256:" + strings.ToUpper(hash), "reason": "malicious"})
	if err != nil {
		t.Fatal(err)
	}
	res, callErr = tool.Call(ctx, good, nil)
	if callErr != nil || res.IsError || reported == nil || reported.ArtifactHash != hash {
		t.Fatalf("SHA report = result:%s err:%v reported:%+v", res.Flatten(), callErr, reported)
	}
}
