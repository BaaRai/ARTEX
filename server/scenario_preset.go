package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/scenario"
)

// Scenario presets (#2085): a task may be created with a named bundle of
// existing knobs — noise profile, Turbo (approvals), timeout and run-budget
// caps. The bundle is recorded on the task; no preset means today's
// behavior exactly. A preset never touches scope, target authorization,
// the target gate or sandbox egress: those fields are not part of the
// bundle and creation applies the preset only to the knobs above.
//
// Enforcement, per knob:
//   - Turbo and timeout are per-task fields, set at creation from the bundle.
//   - Budget caps intersect with the env-configured budgets when the task's
//     ledger is created (engine_budget.go): a preset can only tighten.
//   - Noise is a process-wide setting, so the task's recorded profile is
//     combined as the stricter of global and preset at the call sites that
//     know the task (agent prompts, WebFetch, http custom tools; see
//     egress.GovernorForTaskNoise). It can tighten pacing for the task,
//     never loosen the operator's global setting.

// scenarioState is a live task's recorded preset posture. It is swapped
// atomically when a knob edit (Turbo flip, timeout extend/clear) updates
// the recorded bundle, mirroring the database row. It also carries the
// live Turbo flag: Turbo is part of the bundle, so a reader that reports
// both (taskDTO) must take them from this one snapshot — reading t.turbo
// separately can split a concurrent flip into turbo:true beside a bundle
// with turbo:false and no "(customized)" label. t.turbo remains the fast
// atomic the engine and the target scope poll; this copy is updated in the
// same store as the bundle it belongs to.
type scenarioState struct {
	preset     string
	customized bool
	bundle     *scenario.Bundle // nil = no preset
	turbo      bool             // live Turbo flag of this snapshot
}

// scenarioSnapshot returns the task's recorded preset posture.
func (t *Task) scenarioSnapshot() scenarioState {
	if t == nil {
		return scenarioState{}
	}
	if st := t.scenario.Load(); st != nil {
		return *st
	}
	// No posture recorded yet (a task handle built without setScenario):
	// the live flag alone, with no bundle to disagree with.
	return scenarioState{turbo: t.turbo.Load()}
}

// setScenario records the preset posture and live Turbo flag loaded from
// the database row, in one atomic store.
func (t *Task) setScenario(preset string, customized bool, bundle *scenario.Bundle, turbo bool) {
	if preset == "" || bundle == nil {
		t.scenario.Store(&scenarioState{turbo: turbo})
		return
	}
	cp := *bundle
	t.scenario.Store(&scenarioState{preset: preset, customized: customized, bundle: &cp, turbo: turbo})
}

// syncScenarioKnob mirrors a knob edit into the recorded bundle and
// recomputes the customized flag, matching what the db layer persisted in
// the same transaction. A task without a preset is untouched.
func (t *Task) syncScenarioKnob(mutate func(*scenario.Bundle)) {
	st := t.scenarioSnapshot()
	if st.preset == "" || st.bundle == nil {
		return
	}
	preset, ok := scenario.ByName(st.preset)
	if !ok {
		return
	}
	next := *st.bundle
	mutate(&next)
	// The bundle mirrors the live Turbo flag, so the snapshot's copy
	// follows the mutated bundle in the same store.
	t.scenario.Store(&scenarioState{preset: st.preset, customized: preset.Customized(next), bundle: &next, turbo: next.Turbo})
}

// label is the display label of this snapshot's preset ("Lab",
// "Client engagement (customized)"), or "" without a preset. Callers that
// already captured a snapshot must label that snapshot, not re-read the
// task, so label, customized flag and bundle always describe one state.
func (st scenarioState) label() string {
	if st.preset == "" || st.bundle == nil {
		return ""
	}
	preset, ok := scenario.ByName(st.preset)
	if !ok {
		return ""
	}
	return preset.DisplayLabel(*st.bundle)
}

// scenarioLabel is the display label of the task's preset, or "" without one.
func (t *Task) scenarioLabel() string { return t.scenarioSnapshot().label() }

// taskNoiseProfile resolves a task's recorded preset noise profile for the
// agent prompt/WebFetch governor wiring; "" = no preset.
func (m *Manager) taskNoiseProfile(taskID int64) string {
	if m == nil || taskID <= 0 {
		return ""
	}
	t, ok := m.Task(strconv.FormatInt(taskID, 10))
	if !ok {
		return ""
	}
	st := t.scenarioSnapshot()
	if st.bundle == nil {
		return ""
	}
	return st.bundle.NoiseProfile
}

// taskBudgetCaps returns the recorded preset budget caps of a task as
// agent budgets; ok is false when the task has no preset, so the caller
// keeps the env budgets exactly as today.
func (m *Manager) taskBudgetCaps(taskID string) (task, intent agent.Budget, ok bool) {
	if m == nil {
		return agent.Budget{}, agent.Budget{}, false
	}
	t, found := m.Task(taskID)
	if !found {
		return agent.Budget{}, agent.Budget{}, false
	}
	st := t.scenarioSnapshot()
	if st.bundle == nil {
		return agent.Budget{}, agent.Budget{}, false
	}
	b := st.bundle
	return agent.NewBudgetWithCost(b.BudgetTaskTokens, b.BudgetTaskTurns, b.BudgetTaskCostMicros),
		agent.NewBudgetWithCost(b.BudgetIntentTokens, b.BudgetIntentTurns, b.BudgetIntentCostMicros),
		true
}

// resolveCreateScenario turns the preset fields of a create-task request
// into the values creation must use. Without a preset it returns the
// request's own Turbo/timeout untouched (today's behavior, byte for byte)
// and no bundle. With a preset, explicit request fields win over the
// bundle — an explicit turbo, an explicit timeout_seconds (0 included:
// that is the operator clearing the timeout to no limit, distinct from
// omitting the field, which keeps the preset default), and every
// scenario_overrides field — and any deviation marks the preset customized.
func resolveCreateScenario(req createTaskReq) (turbo bool, timeoutSeconds int, opts scenarioCreateOpts, err error) {
	turbo = req.Turbo == nil || *req.Turbo
	if req.TimeoutSeconds != nil && *req.TimeoutSeconds > 0 {
		timeoutSeconds = *req.TimeoutSeconds
	}
	if strings.TrimSpace(req.ScenarioPreset) == "" {
		if req.ScenarioOverrides != nil {
			return turbo, timeoutSeconds, opts, errScenarioOverridesWithoutPreset
		}
		return turbo, timeoutSeconds, opts, nil
	}
	overrides := scenario.Overrides{}
	if req.ScenarioOverrides != nil {
		overrides = *req.ScenarioOverrides
	}
	// The form's own Turbo/timeout fields are explicit operator choices and
	// override the bundle the same way scenario_overrides does. The timeout
	// is a pointer so an explicit 0 (the operator cleared the form's timeout
	// to no limit) overrides too, while an omitted field keeps the bundle
	// value; a negative explicit value clamps to no limit, as before.
	if req.Turbo != nil && overrides.Turbo == nil {
		overrides.Turbo = req.Turbo
	}
	if req.TimeoutSeconds != nil && overrides.TimeoutSeconds == nil {
		explicit := max(*req.TimeoutSeconds, 0)
		overrides.TimeoutSeconds = &explicit
	}
	preset, bundle, customized, err := scenario.Resolve(req.ScenarioPreset, overrides)
	if err != nil {
		return turbo, timeoutSeconds, opts, err
	}
	return bundle.Turbo, bundle.TimeoutSeconds, scenarioCreateOpts{
		preset: preset.Name, customized: customized, bundle: &bundle,
	}, nil
}

type scenarioCreateOpts struct {
	preset     string
	customized bool
	bundle     *scenario.Bundle
}

// applyTo copies the resolved preset posture into the db creation options.
func (o scenarioCreateOpts) applyTo(opts *pgdb.TaskCreateOptions) {
	opts.ScenarioPreset = o.preset
	opts.ScenarioPresetCustomized = o.customized
	opts.ScenarioPresetBundle = o.bundle
}

var errScenarioOverridesWithoutPreset = errors.New("scenario_overrides requires scenario_preset")

// scenarioPresets serves GET /api/scenario-presets: the built-in presets
// with the exact bundle values applying one sets, so the creation UI (and
// API clients) can show them before anything is applied.
func (s *Server) scenarioPresets(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"presets": scenario.All()})
}
