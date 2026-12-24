// Package scenario defines the built-in scenario presets a task can be
// created with (#2085): Lab, Client engagement and Bug bounty. A preset is a
// transparent bundle of knobs that already exist elsewhere in ARTEX — the
// noise profile (egress), Turbo mode (approval requests accepted
// automatically, server/manager.go), the task timeout and the hierarchical
// run budgets (agent/budget.go). It adds no enforcement machinery of its own
// and it never touches scope, target authorization or egress policy: those
// stay exactly as the operator configured them, in every preset, Lab
// included.
//
// The package is deliberately dependency-free (plain values only) so the db,
// server and agent packages can all share the definitions without cycles.
package scenario

import (
	"errors"
	"fmt"
	"strings"
)

// Preset names, as stored on tasks.scenario_preset and sent by API clients.
// The empty name means "no preset": today's behavior, unchanged.
const (
	None      = ""
	Lab       = "lab"
	Client    = "client"
	BugBounty = "bug_bounty"
)

// ErrUnknownPreset is returned for a preset name that is not built in.
var ErrUnknownPreset = errors.New("unknown scenario preset")

// Bundle is the final set of knob values a preset resolved to for one task.
// It is recorded on the task (tasks.scenario_preset_bundle) so a report or
// audit can state under which posture the run happened, including any
// operator overrides (see Preset.Customized).
//
// Zero values keep the meaning the underlying knob already has: a budget
// dimension of 0 is uncapped (agent.NewBudgetWithCost) and a timeout of 0 is
// "no time limit" (tasks.timeout_seconds). Cost caps are left at 0 by every
// built-in preset: the currency amount an operator is willing to spend is
// theirs to set through ARTEX_*_BUDGET_COST, and a preset must not invent
// one. A preset budget can only tighten the env-configured budget, never
// loosen it (the server intersects the two).
type Bundle struct {
	// NoiseProfile is one of off|quiet|balanced|aggressive (egress.Profiles).
	// It is the task's intended pacing; the effective profile of a task is
	// the stricter of this and the global noise_profile setting, so a preset
	// can tighten pacing for its task but never loosen the operator's
	// global setting.
	NoiseProfile string `json:"noise_profile"`
	// Turbo is the task's Turbo mode: true accepts the task's approval
	// requests automatically (recorded as Turbo decisions). Block rules,
	// the target gate and sandbox egress are unaffected either way.
	Turbo bool `json:"turbo"`
	// TimeoutSeconds is the task-level wall-clock budget; 0 = no limit.
	TimeoutSeconds int `json:"timeout_seconds"`
	// Task budget caps (agent.Budget dimensions); 0 = uncapped.
	BudgetTaskTokens     int64 `json:"budget_task_tokens"`
	BudgetTaskTurns      int64 `json:"budget_task_turns"`
	BudgetTaskCostMicros int64 `json:"budget_task_cost_micros"`
	// Intent (one worker run) budget caps; 0 = uncapped.
	BudgetIntentTokens     int64 `json:"budget_intent_tokens"`
	BudgetIntentTurns      int64 `json:"budget_intent_turns"`
	BudgetIntentCostMicros int64 `json:"budget_intent_cost_micros"`
}

// Validate reports whether b only carries values the underlying knobs accept.
func (b Bundle) Validate() error {
	switch b.NoiseProfile {
	case "off", "quiet", "balanced", "aggressive":
	default:
		return fmt.Errorf("noise_profile must be off, quiet, balanced or aggressive")
	}
	if b.TimeoutSeconds < 0 {
		return fmt.Errorf("timeout_seconds must not be negative")
	}
	for name, v := range map[string]int64{
		"budget_task_tokens":        b.BudgetTaskTokens,
		"budget_task_turns":         b.BudgetTaskTurns,
		"budget_task_cost_micros":   b.BudgetTaskCostMicros,
		"budget_intent_tokens":      b.BudgetIntentTokens,
		"budget_intent_turns":       b.BudgetIntentTurns,
		"budget_intent_cost_micros": b.BudgetIntentCostMicros,
	} {
		if v < 0 {
			return fmt.Errorf("%s must not be negative", name)
		}
	}
	return nil
}

// Overrides carries operator-supplied replacements for individual bundle
// values at task creation. A nil field keeps the preset value; a non-nil
// field replaces it (including with 0/false, which is why these are
// pointers). Any replacement that differs from the preset marks the task's
// preset as customized.
type Overrides struct {
	NoiseProfile           *string `json:"noise_profile,omitempty"`
	Turbo                  *bool   `json:"turbo,omitempty"`
	TimeoutSeconds         *int    `json:"timeout_seconds,omitempty"`
	BudgetTaskTokens       *int64  `json:"budget_task_tokens,omitempty"`
	BudgetTaskTurns        *int64  `json:"budget_task_turns,omitempty"`
	BudgetTaskCostMicros   *int64  `json:"budget_task_cost_micros,omitempty"`
	BudgetIntentTokens     *int64  `json:"budget_intent_tokens,omitempty"`
	BudgetIntentTurns      *int64  `json:"budget_intent_turns,omitempty"`
	BudgetIntentCostMicros *int64  `json:"budget_intent_cost_micros,omitempty"`
}

// Apply returns b with every non-nil override field replaced.
func (b Bundle) Apply(o Overrides) Bundle {
	if o.NoiseProfile != nil {
		b.NoiseProfile = strings.ToLower(strings.TrimSpace(*o.NoiseProfile))
	}
	if o.Turbo != nil {
		b.Turbo = *o.Turbo
	}
	if o.TimeoutSeconds != nil {
		b.TimeoutSeconds = *o.TimeoutSeconds
	}
	if o.BudgetTaskTokens != nil {
		b.BudgetTaskTokens = *o.BudgetTaskTokens
	}
	if o.BudgetTaskTurns != nil {
		b.BudgetTaskTurns = *o.BudgetTaskTurns
	}
	if o.BudgetTaskCostMicros != nil {
		b.BudgetTaskCostMicros = *o.BudgetTaskCostMicros
	}
	if o.BudgetIntentTokens != nil {
		b.BudgetIntentTokens = *o.BudgetIntentTokens
	}
	if o.BudgetIntentTurns != nil {
		b.BudgetIntentTurns = *o.BudgetIntentTurns
	}
	if o.BudgetIntentCostMicros != nil {
		b.BudgetIntentCostMicros = *o.BudgetIntentCostMicros
	}
	return b
}

// Preset is one built-in scenario: a name, a display label, when to use it,
// and the exact bundle applying it sets. The bundle is shown to the operator
// before the task is created; nothing is applied silently.
type Preset struct {
	Name        string `json:"name"`
	Label       string `json:"label"`
	Description string `json:"description"`
	Bundle      Bundle `json:"bundle"`
}

// Customized reports whether bundle deviates from the preset's own values,
// e.g. because the operator overrode a knob at creation or flipped Turbo /
// extended the timeout afterwards. The task then shows as "Lab (customized)"
// so the deviation stays visible.
func (p Preset) Customized(bundle Bundle) bool { return bundle != p.Bundle }

// DisplayLabel is the preset label, with the customized marker when the
// recorded bundle deviates from the preset.
func (p Preset) DisplayLabel(bundle Bundle) string {
	if p.Customized(bundle) {
		return p.Label + " (customized)"
	}
	return p.Label
}

// presets are the built-ins, in display order. The values are starting
// points for maintainers to tune, sized against the budget estimator's
// defaults (one worker run ≈ 50k tokens / 10 turns, one planner round
// ≈ 10k tokens / 2 turns; agent/budget.go):
//
//   - Lab: own/disposable target, maximize coverage. Aggressive pacing,
//     approvals auto-accepted (Turbo), no wall-clock limit, generous caps
//     (~90 worker runs). Scope and egress enforcement are unchanged.
//   - Client: authorized test against a system someone operates. Quiet
//     pacing, every approval waits for the operator, a 4h wall-clock
//     budget and moderate caps (~16 worker runs).
//   - Bug bounty: third-party scope, protect the account. Quiet pacing,
//     approvals wait, a 2h budget and conservative caps (~7 worker runs).
var presets = []Preset{
	{
		Name:        Lab,
		Label:       "Lab",
		Description: "Own or disposable target: maximize coverage. Aggressive noise, approvals auto-accepted (Turbo), no time limit, generous budget. Scope and egress enforcement are unchanged.",
		Bundle: Bundle{
			NoiseProfile:       "aggressive",
			Turbo:              true,
			TimeoutSeconds:     0,
			BudgetTaskTokens:   5_000_000,
			BudgetTaskTurns:    500,
			BudgetIntentTokens: 500_000,
			BudgetIntentTurns:  50,
		},
	},
	{
		Name:        Client,
		Label:       "Client engagement",
		Description: "Authorized test of a system someone operates: protect production. Quiet noise, approvals wait for the operator, 4h time budget, moderate budget caps.",
		Bundle: Bundle{
			NoiseProfile:       "quiet",
			Turbo:              false,
			TimeoutSeconds:     4 * 60 * 60,
			BudgetTaskTokens:   1_000_000,
			BudgetTaskTurns:    200,
			BudgetIntentTokens: 200_000,
			BudgetIntentTurns:  30,
		},
	},
	{
		Name:        BugBounty,
		Label:       "Bug bounty",
		Description: "Third-party program scope: protect the account. Quiet noise, approvals wait for the operator, 2h time budget, conservative budget caps.",
		Bundle: Bundle{
			NoiseProfile:       "quiet",
			Turbo:              false,
			TimeoutSeconds:     2 * 60 * 60,
			BudgetTaskTokens:   500_000,
			BudgetTaskTurns:    100,
			BudgetIntentTokens: 100_000,
			BudgetIntentTurns:  20,
		},
	},
}

// All returns the built-in presets in display order. The returned slice is a
// copy; callers may not mutate the definitions.
func All() []Preset {
	out := make([]Preset, len(presets))
	copy(out, presets)
	return out
}

// ByName returns the preset name names (case-insensitive, surrounding space
// ignored). The empty name is not a preset: ok is false, so "no preset"
// stays distinguishable from a typo.
func ByName(name string) (Preset, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, p := range presets {
		if p.Name == name {
			return p, true
		}
	}
	return Preset{}, false
}

// Resolve turns a requested preset name plus operator overrides into the
// bundle to record on the task. An empty name resolves to no preset
// (Preset{}, Bundle{}, false, nil) and the caller must then keep today's
// behavior exactly. An unknown name is ErrUnknownPreset.
func Resolve(name string, o Overrides) (preset Preset, bundle Bundle, customized bool, err error) {
	if strings.TrimSpace(name) == "" {
		return Preset{}, Bundle{}, false, nil
	}
	preset, ok := ByName(name)
	if !ok {
		return Preset{}, Bundle{}, false, fmt.Errorf("%w: %q (want lab, client or bug_bounty)", ErrUnknownPreset, name)
	}
	bundle = preset.Bundle.Apply(o)
	if err := bundle.Validate(); err != nil {
		return Preset{}, Bundle{}, false, err
	}
	return preset, bundle, preset.Customized(bundle), nil
}

// noiseRank orders noise profiles by pacing strictness: a lower rank paces
// harder (quiet 2 rps < balanced 5 < aggressive 20 < off, unpaced). It
// mirrors egress.Profiles; scenario stays dependency-free, and a test in the
// egress package pins the two orderings together.
func noiseRank(name string) (int, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "quiet":
		return 0, true
	case "balanced":
		return 1, true
	case "aggressive":
		return 2, true
	case "off":
		return 3, true
	}
	return 0, false
}

// StricterNoise returns the more strictly paced of two noise profile names.
// An empty or unknown name is treated as "no opinion" and the other name
// wins, so a task without a preset follows the global setting exactly and a
// preset can only tighten pacing, never loosen the operator's global
// setting. Two unknown names resolve to "off" (the global default).
func StricterNoise(a, b string) string {
	ra, oka := noiseRank(a)
	rb, okb := noiseRank(b)
	switch {
	case oka && okb:
		if ra <= rb {
			return strings.ToLower(strings.TrimSpace(a))
		}
		return strings.ToLower(strings.TrimSpace(b))
	case oka:
		return strings.ToLower(strings.TrimSpace(a))
	case okb:
		return strings.ToLower(strings.TrimSpace(b))
	}
	return "off"
}
