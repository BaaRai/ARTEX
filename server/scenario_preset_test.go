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
	turbo, timeout, opts, err := resolveCreateScenario(createTaskReq{TimeoutSeconds: 600})
	if err != nil || !turbo || timeout != 600 || opts.bundle != nil || opts.preset != "" {
		t.Fatalf("no preset = turbo=%v timeout=%d opts=%+v err=%v", turbo, timeout, opts, err)
	}
	turbo, timeout, _, err = resolveCreateScenario(createTaskReq{Turbo: boolPtr(false), TimeoutSeconds: -5})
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
		TimeoutSeconds: preset.Bundle.TimeoutSeconds,
	})
	if err != nil || opts.customized {
		t.Fatalf("form-equal values customized=%v err=%v", opts.customized, err)
	}

	// Deviating form values win and mark the preset customized.
	turbo, timeout, opts, err = resolveCreateScenario(createTaskReq{
		ScenarioPreset: scenario.BugBounty,
		Turbo:          boolPtr(true),
		TimeoutSeconds: 3600,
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
	task.setScenario(preset.Name, false, &bundle)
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
