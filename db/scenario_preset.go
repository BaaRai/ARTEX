package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Autumn-27/artex/scenario"
)

// ErrScenarioPresetInvalid marks a task-creation request whose scenario
// preset bundle is unknown, incomplete or inconsistent with the knobs it
// claims to record. Callers map it to a 400.
var ErrScenarioPresetInvalid = errors.New("invalid scenario preset")

// validateScenarioCreateOptions checks the scenario preset fields of a task
// creation and returns the bundle JSON to store (nil = SQL NULL, no preset).
// The recorded bundle must describe the posture that actually runs: its
// Turbo and TimeoutSeconds must match the creation options, and the
// customized flag must agree with the preset definition. Anything else is
// refused instead of recording a posture that never happened.
func validateScenarioCreateOptions(opts TaskCreateOptions) (any, error) {
	if opts.ScenarioPreset == "" {
		if opts.ScenarioPresetBundle != nil || opts.ScenarioPresetCustomized {
			return nil, fmt.Errorf("%w: bundle/customized without a preset name", ErrScenarioPresetInvalid)
		}
		return nil, nil
	}
	preset, ok := scenario.ByName(opts.ScenarioPreset)
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrScenarioPresetInvalid, opts.ScenarioPreset)
	}
	if opts.ScenarioPresetBundle == nil {
		return nil, fmt.Errorf("%w: preset %q without a recorded bundle", ErrScenarioPresetInvalid, opts.ScenarioPreset)
	}
	bundle := *opts.ScenarioPresetBundle
	if err := bundle.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrScenarioPresetInvalid, err)
	}
	timeout := opts.TimeoutSeconds
	if timeout < 0 {
		timeout = 0 // creation normalizes a negative timeout to "no limit"
	}
	if bundle.Turbo != opts.Turbo || bundle.TimeoutSeconds != timeout {
		return nil, fmt.Errorf("%w: bundle turbo/timeout does not match the task options", ErrScenarioPresetInvalid)
	}
	if opts.ScenarioPresetCustomized != preset.Customized(bundle) {
		return nil, fmt.Errorf("%w: customized flag does not match the bundle", ErrScenarioPresetInvalid)
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		return nil, err
	}
	return string(raw), nil
}

// parseScenarioBundle decodes a stored bundle; nil for NULL/empty/corrupt
// (a corrupt bundle must not break reading the task itself).
func parseScenarioBundle(raw []byte) *scenario.Bundle {
	if len(raw) == 0 {
		return nil
	}
	var bundle scenario.Bundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil
	}
	return &bundle
}

// syncScenarioBundle rewrites the recorded bundle of a preset task after one
// of its knobs was edited (Turbo flipped, timeout extended/cleared), inside
// the caller's transaction, and recomputes the customized flag against the
// preset definition. A task without a preset is left untouched. It returns
// the updated bundle and customized flag for the caller's in-memory copy.
func syncScenarioBundle(tx interface {
	Exec(query string, args ...any) (sql.Result, error)
}, taskID int64, presetName string, bundle *scenario.Bundle, mutate func(*scenario.Bundle)) (*scenario.Bundle, bool, error) {
	if presetName == "" || bundle == nil {
		return bundle, false, nil
	}
	preset, ok := scenario.ByName(presetName)
	if !ok {
		return bundle, false, fmt.Errorf("%w: %q", ErrScenarioPresetInvalid, presetName)
	}
	next := *bundle
	mutate(&next)
	if err := next.Validate(); err != nil {
		return bundle, false, err
	}
	raw, err := json.Marshal(next)
	if err != nil {
		return bundle, false, err
	}
	customized := preset.Customized(next)
	if _, err := tx.Exec(`UPDATE tasks SET scenario_preset_bundle=$2, scenario_preset_customized=$3 WHERE id=$1`,
		taskID, string(raw), customized); err != nil {
		return bundle, false, err
	}
	return &next, customized, nil
}

// scenarioPresetDefaultJSON returns the built-in preset bundles as JSON, for
// the single-statement timeout updates in tasks.go that recompute the
// customized flag in SQL (jsonb equality is semantic, so the comparison
// matches scenario.Preset.Customized on the decoded bundle).
func scenarioPresetDefaultJSON() (lab, client, bounty string) {
	out := map[string]string{}
	for _, preset := range scenario.All() {
		raw, _ := json.Marshal(preset.Bundle)
		out[preset.Name] = string(raw)
	}
	return out[scenario.Lab], out[scenario.Client], out[scenario.BugBounty]
}
