package server

import (
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/scenario"
)

func boolPtr(b bool) *bool { return &b }
func intPtr(i int) *int    { return &i }

func TestResolveCreateScenarioNoPresetUnchanged(t *testing.T) {
	// Omitted turbo defaults on, timeout passes through: today's behavior.
	turbo, timeout, opts, err := resolveCreateScenario(createTaskReq{TimeoutSeconds: intPtr(600)})
	if err != nil || !turbo || timeout != 600 || opts.bundle != nil || opts.preset != "" {
		t.Fatalf("no preset = turbo=%v timeout=%d opts=%+v err=%v", turbo, timeout, opts, err)
	}
	turbo, timeout, _, err = resolveCreateScenario(createTaskReq{Turbo: boolPtr(false), TimeoutSeconds: intPtr(-5)})
	if err != nil || turbo || timeout != 0 {
		t.Fatalf("explicit no-preset = turbo=%v timeout=%d err=%v", turbo, timeout, err)
	}
	// Overrides without a preset are a request error, not silently dropped.
	if _, _, _, err := resolveCreateScenario(createTaskReq{
		ScenarioOverrides: &scenario.Overrides{Turbo: boolPtr(true)},
	}); err == nil {
		t.Fatal("overrides without preset accepted")
	}
}

func TestResolveCreateScenarioPreset(t *testing.T) {
	turbo, timeout, opts, err := resolveCreateScenario(createTaskReq{ScenarioPreset: "client"})
	if err != nil {
		t.Fatal(err)
	}
	preset, _ := scenario.ByName(scenario.Client)
	if turbo != preset.Bundle.Turbo || timeout != preset.Bundle.TimeoutSeconds {
		t.Fatalf("client resolved turbo=%v timeout=%d, want bundle %+v", turbo, timeout, preset.Bundle)
	}
	if opts.preset != scenario.Client || opts.customized || opts.bundle == nil || *opts.bundle != preset.Bundle {
		t.Fatalf("client opts = %+v", opts)
	}

	// The form always sends turbo/timeout explicitly; values equal to the
	// bundle are not a customization.
	_, _, opts, err = resolveCreateScenario(createTaskReq{
		ScenarioPreset: scenario.Client,
		Turbo:          boolPtr(preset.Bundle.Turbo),
		TimeoutSeconds: intPtr(preset.Bundle.TimeoutSeconds),
	})
	if err != nil || opts.customized {
		t.Fatalf("form-equal values customized=%v err=%v", opts.customized, err)
	}

	// Deviating form values win and mark the preset customized.
	turbo, timeout, opts, err = resolveCreateScenario(createTaskReq{
		ScenarioPreset: scenario.BugBounty,
		Turbo:          boolPtr(true),
		TimeoutSeconds: intPtr(3600),
	})
	if err != nil || !turbo || timeout != 3600 || !opts.customized {
		t.Fatalf("deviating form = turbo=%v timeout=%d customized=%v err=%v", turbo, timeout, opts.customized, err)
	}
	if opts.bundle == nil || !opts.bundle.Turbo || opts.bundle.TimeoutSeconds != 3600 ||
		opts.bundle.NoiseProfile != "quiet" {
		t.Fatalf("deviating bundle = %+v", opts.bundle)
	}

	// scenario_overrides can express an explicit no-limit timeout.
	_, timeout, opts, err = resolveCreateScenario(createTaskReq{
		ScenarioPreset:    scenario.Client,
		ScenarioOverrides: &scenario.Overrides{TimeoutSeconds: intPtr(0)},
	})
	if err != nil || timeout != 0 || !opts.customized {
		t.Fatalf("explicit no-limit = timeout=%d customized=%v err=%v", timeout, opts.customized, err)
	}

	// An explicit timeout_seconds:0 is the operator clearing the timeout to
	// no limit; it must not silently restore the preset timeout. Omitting
	// the field keeps the preset default (checked above for "client").
	for _, name := range []string{scenario.Client, scenario.BugBounty} {
		_, timeout, opts, err = resolveCreateScenario(createTaskReq{
			ScenarioPreset: name,
			TimeoutSeconds: intPtr(0),
		})
		if err != nil || timeout != 0 || !opts.customized || opts.bundle == nil || opts.bundle.TimeoutSeconds != 0 {
			t.Fatalf("%s cleared timeout = timeout=%d opts=%+v err=%v", name, timeout, opts, err)
		}
	}

	// A whitespace-only preset name is no preset (scenario.Resolve agrees):
	// the caller's own Turbo/timeout pass through and no bundle is attached,
	// instead of an empty bundle the db layer would reject.
	turbo, timeout, opts, err = resolveCreateScenario(createTaskReq{
		ScenarioPreset: "  ",
		Turbo:          boolPtr(false),
		TimeoutSeconds: intPtr(600),
	})
	if err != nil || turbo || timeout != 600 || opts.bundle != nil || opts.preset != "" {
		t.Fatalf("blank preset = turbo=%v timeout=%d opts=%+v err=%v", turbo, timeout, opts, err)
	}
	if _, _, _, err := resolveCreateScenario(createTaskReq{
		ScenarioPreset:    "  ",
		ScenarioOverrides: &scenario.Overrides{Turbo: boolPtr(true)},
	}); err == nil {
		t.Fatal("overrides with a blank preset accepted")
	}

	if _, _, _, err := resolveCreateScenario(createTaskReq{ScenarioPreset: "internal"}); err == nil {
		t.Fatal("unknown preset accepted")
	}
}

func TestTaskScenarioNoiseAndBudgetCaps(t *testing.T) {
	preset, bundle, _, err := scenario.Resolve(scenario.BugBounty, scenario.Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	task := &Task{ID: "7"}
	task.setScenario(preset.Name, false, &bundle, bundle.Turbo)
	plain := &Task{ID: "8"}
	m := &Manager{tasks: map[string]*Task{"7": task, "8": plain}}

	if got := m.taskNoiseProfile(7); got != "quiet" {
		t.Fatalf("taskNoiseProfile(7) = %q", got)
	}
	if got := m.taskNoiseProfile(8); got != "" {
		t.Fatalf("taskNoiseProfile(plain) = %q, want empty", got)
	}
	if got := m.taskNoiseProfile(99); got != "" {
		t.Fatalf("taskNoiseProfile(unknown) = %q, want empty", got)
	}

	taskCaps, intentCaps, ok := m.taskBudgetCaps("7")
	if !ok || taskCaps.Tokens != bundle.BudgetTaskTokens || intentCaps.Turns != bundle.BudgetIntentTurns {
		t.Fatalf("taskBudgetCaps = %+v %+v ok=%v", taskCaps, intentCaps, ok)
	}
	if _, _, ok := m.taskBudgetCaps("8"); ok {
		t.Fatal("plain task reported preset budget caps")
	}
	// Intersection with env caps only ever tightens.
	env := agent.NewBudgetWithCost(2_000_000, 0, 0)
	if got := agent.MinBudget(env, taskCaps); got.Tokens != bundle.BudgetTaskTokens {
		t.Fatalf("intersected tokens = %d, want preset cap %d", got.Tokens, bundle.BudgetTaskTokens)
	}

	// A knob edit mirrors into the bundle and the label.
	if got := task.scenarioLabel(); got != "Bug bounty" {
		t.Fatalf("label = %q", got)
	}
	task.syncScenarioKnob(func(b *scenario.Bundle) { b.Turbo = true })
	if got := task.scenarioLabel(); got != "Bug bounty (customized)" {
		t.Fatalf("label after edit = %q", got)
	}
	if got := plain.scenarioLabel(); got != "" {
		t.Fatalf("plain label = %q", got)
	}
}

func TestTaskDTOScenarioFieldsDescribeOneSnapshot(t *testing.T) {
	preset, bundle, _, err := scenario.Resolve(scenario.BugBounty, scenario.Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	task := &Task{ID: "9"}
	task.setScenario(preset.Name, false, &bundle, bundle.Turbo)
	// Capture the snapshot taskDTO would use, then mutate the task as a
	// concurrent Turbo flip would: the captured label and Turbo flag must
	// still describe the captured bundle, not the new state. The live
	// atomic is flipped first, as UpdateTaskMetadata does, so a DTO that
	// read t.turbo separately from the snapshot would split the flip.
	scen := task.scenarioSnapshot()
	task.turbo.Store(true)
	// Between the live flip and the knob sync the snapshot is still the
	// uncustomized bundle: a DTO built now must report the snapshot's
	// Turbo, not the flipped atomic, or Turbo would split from its bundle
	// and label. (After the sync both read true and the split is invisible.)
	mid := taskDTO(task, "running")
	if mid.ScenarioBundle == nil || mid.Turbo != mid.ScenarioBundle.Turbo || mid.ScenarioCustomized ||
		mid.ScenarioPresetLabel != "Bug bounty" {
		t.Fatalf("mid-flip dto turbo=%v bundle=%+v customized=%v label=%q: Turbo must match the snapshot bundle",
			mid.Turbo, mid.ScenarioBundle, mid.ScenarioCustomized, mid.ScenarioPresetLabel)
	}
	task.syncScenarioKnob(func(b *scenario.Bundle) { b.Turbo = true })
	if got := scen.label(); got != "Bug bounty" || scen.customized || scen.turbo != bundle.Turbo {
		t.Fatalf("snapshot label = %q customized=%v turbo=%v, want uncustomized Bug bounty with turbo=%v",
			got, scen.customized, scen.turbo, bundle.Turbo)
	}
	dto := taskDTO(task, "running")
	if dto.ScenarioPresetLabel != "Bug bounty (customized)" || !dto.ScenarioCustomized ||
		dto.ScenarioBundle == nil || !dto.ScenarioBundle.Turbo || !dto.Turbo {
		t.Fatalf("dto scenario fields disagree: label=%q customized=%v turbo=%v bundle=%+v",
			dto.ScenarioPresetLabel, dto.ScenarioCustomized, dto.Turbo, dto.ScenarioBundle)
	}
	// A task without a preset still reports its live Turbo flag from the
	// same snapshot, with no bundle or label.
	plain := &Task{ID: "10"}
	plain.turbo.Store(true)
	plain.setScenario("", false, nil, true)
	if dto := taskDTO(plain, "running"); !dto.Turbo || dto.ScenarioBundle != nil || dto.ScenarioPresetLabel != "" {
		t.Fatalf("plain dto turbo=%v bundle=%+v label=%q, want turbo on, no bundle/label",
			dto.Turbo, dto.ScenarioBundle, dto.ScenarioPresetLabel)
	}
}
