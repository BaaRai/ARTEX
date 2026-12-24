package db

import (
	"errors"
	"testing"

	"github.com/Autumn-27/artex/scenario"
)

func TestValidateScenarioCreateOptions(t *testing.T) {
	// No preset: exactly today's creation.
	if raw, err := validateScenarioCreateOptions(TaskCreateOptions{Turbo: true}); err != nil || raw != nil {
		t.Fatalf("no preset = %v, %v", raw, err)
	}
	preset, bundle, customized, err := scenario.Resolve(scenario.Client, scenario.Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	good := TaskCreateOptions{
		Turbo: bundle.Turbo, TimeoutSeconds: bundle.TimeoutSeconds,
		ScenarioPreset: preset.Name, ScenarioPresetCustomized: customized,
		ScenarioPresetBundle: &bundle,
	}
	if raw, err := validateScenarioCreateOptions(good); err != nil || raw == nil {
		t.Fatalf("good preset = %v, %v", raw, err)
	}

	bad := []TaskCreateOptions{
		{ScenarioPresetBundle: &bundle},                             // bundle without a name
		{ScenarioPresetCustomized: true},                            // customized without a name
		{ScenarioPreset: "internal", ScenarioPresetBundle: &bundle}, // unknown preset
		{ScenarioPreset: scenario.Client},                           // preset without a bundle
		{ScenarioPreset: scenario.Client, ScenarioPresetBundle: &bundle, Turbo: true, TimeoutSeconds: bundle.TimeoutSeconds},                    // bundle/options mismatch
		{ScenarioPreset: scenario.Client, ScenarioPresetBundle: &bundle, TimeoutSeconds: bundle.TimeoutSeconds, ScenarioPresetCustomized: true}, // customized flag mismatch
	}
	for i, opts := range bad {
		if _, err := validateScenarioCreateOptions(opts); !errors.Is(err, ErrScenarioPresetInvalid) {
			t.Fatalf("bad[%d] err = %v, want ErrScenarioPresetInvalid", i, err)
		}
	}
}

func TestScenarioPresetRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	// No preset: bundle stays NULL and the task reads back without one.
	plain, err := d.CreateTaskWithOptions("plain", "goal", TaskCreateOptions{Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	got, err := d.GetTask(plain.ID)
	if err != nil || got == nil {
		t.Fatalf("GetTask plain = %+v, %v", got, err)
	}
	if got.ScenarioPreset != "" || got.ScenarioPresetBundle != nil || got.ScenarioPresetCustomized {
		t.Fatalf("plain task gained a preset: %+v", got)
	}

	preset, bundle, customized, err := scenario.Resolve(scenario.BugBounty, scenario.Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("bounty", "goal", TaskCreateOptions{
		Turbo: bundle.Turbo, TimeoutSeconds: bundle.TimeoutSeconds,
		ScenarioPreset: preset.Name, ScenarioPresetCustomized: customized,
		ScenarioPresetBundle: &bundle,
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err = d.GetTask(task.ID)
	if err != nil || got == nil {
		t.Fatalf("GetTask preset = %+v, %v", got, err)
	}
	if got.ScenarioPreset != scenario.BugBounty || got.ScenarioPresetCustomized ||
		got.ScenarioPresetBundle == nil || *got.ScenarioPresetBundle != bundle {
		t.Fatalf("preset round trip = %+v bundle=%+v", got, got.ScenarioPresetBundle)
	}
	if got.Turbo || got.TimeoutSeconds != bundle.TimeoutSeconds {
		t.Fatalf("preset knobs not applied: turbo=%v timeout=%d", got.Turbo, got.TimeoutSeconds)
	}

	// Flipping Turbo afterwards updates the recorded bundle and marks the
	// preset customized, in the same transaction.
	turbo := true
	updated, err := d.UpdateTask(task.ID, TaskPatch{Turbo: &turbo})
	if err != nil || updated == nil {
		t.Fatalf("UpdateTask turbo = %+v, %v", updated, err)
	}
	if !updated.ScenarioPresetCustomized || updated.ScenarioPresetBundle == nil || !updated.ScenarioPresetBundle.Turbo {
		t.Fatalf("turbo flip did not customize: %+v bundle=%+v", updated, updated.ScenarioPresetBundle)
	}

	// Extending the timeout keeps the bundle describing the running posture.
	newTimeout, _, err := d.ExtendTaskTimeout(task.ID, 600)
	if err != nil {
		t.Fatal(err)
	}
	got, err = d.GetTask(task.ID)
	if err != nil || got == nil {
		t.Fatalf("GetTask after extend = %+v, %v", got, err)
	}
	if got.TimeoutSeconds != newTimeout || got.ScenarioPresetBundle == nil ||
		got.ScenarioPresetBundle.TimeoutSeconds != newTimeout || !got.ScenarioPresetCustomized {
		t.Fatalf("extend did not sync bundle: %+v bundle=%+v", got, got.ScenarioPresetBundle)
	}

	// Clearing the timeout syncs the bundle to "no limit".
	changed, err := d.ClearTaskTimeout(task.ID)
	if err != nil || !changed {
		t.Fatalf("ClearTaskTimeout = %v, %v", changed, err)
	}
	got, err = d.GetTask(task.ID)
	if err != nil || got == nil {
		t.Fatalf("GetTask after clear = %+v, %v", got, err)
	}
	if got.ScenarioPresetBundle == nil || got.ScenarioPresetBundle.TimeoutSeconds != 0 {
		t.Fatalf("clear did not sync bundle: %+v", got.ScenarioPresetBundle)
	}
}
