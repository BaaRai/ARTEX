package egress

import "github.com/Autumn-27/artex/scenario"

// Per-task noise pacing for scenario presets (#2085). The noise profile is a
// process-wide setting (noise_profile / ARTEX_NOISE_PROFILE); a task created
// with a scenario preset additionally records an intended profile in its
// bundle. The effective profile of such a task is the stricter of the two
// (scenario.StricterNoise): a preset can tighten pacing for its own task —
// Client/Bug bounty stay quiet even when the global setting is off — but it
// can never loosen the operator's global setting, so a Lab task under a
// global quiet setting still paces quietly. A task without a preset resolves
// to Current() exactly, unchanged.
//
// This only paces platform-owned HTTP requests whose call site knows the
// task (WebFetch, the http custom tools) and the scanner guidance in agent
// prompts. It does not change scope, target authorization or sandbox egress
// policy, and the recording-proxy pacing of Bash traffic stays on the global
// profile (the prompt's scanner flags remain the brake there, as today).

// The preset governors are cached on the global governor itself
// (Governor.presets, keyed by effective profile), so tasks sharing an
// effective profile also share its per-host pacing buckets (stricter, never
// looser, than pacing each task alone), a SetProfile starts fresh preset
// buckets against the new global governor instead of pacing against the
// replaced one, and the replaced governor — with its preset governors, host
// state and cached responses — becomes collectable once its in-flight
// requests finish instead of being retained by a package-level cache.

// EffectiveProfileForTask returns the noise profile a task with the recorded
// preset profile taskNoise runs under: the stricter of the global profile
// and taskNoise. An empty or unknown taskNoise returns the global profile
// exactly.
func EffectiveProfileForTask(taskNoise string) Profile {
	global := CurrentProfile()
	effective := scenario.StricterNoise(global.Name, taskNoise)
	if effective == global.Name {
		return global
	}
	p, ok := ProfileByName(effective)
	if !ok {
		return global
	}
	return p
}

// GovernorForTaskNoise returns the governor pacing a task's platform-owned
// requests: Current() when the task's effective profile is the global one
// (including every task without a preset), else the shared governor of the
// stricter effective profile. That governor also acquires the global
// governor on every send, so preset traffic counts against the global
// per-host slot and token caps too: under a looser global profile a preset
// task tightens pacing, it never adds a slot or bucket on top of the
// operator's caps. Under global off there is no global cap to count
// against and the preset governor paces alone.
func GovernorForTaskNoise(taskNoise string) *Governor {
	global := Current()
	effective := scenario.StricterNoise(global.p.Name, taskNoise)
	if effective == global.p.Name {
		return global
	}
	if g, ok := global.presets.Load(effective); ok {
		return g.(*Governor)
	}
	p, ok := ProfileByName(effective)
	if !ok {
		return global
	}
	composite := New(p)
	if !global.off() {
		composite.also = global
	}
	g, _ := global.presets.LoadOrStore(effective, composite)
	return g.(*Governor)
}
