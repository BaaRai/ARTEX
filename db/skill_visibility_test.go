package db

import (
	"database/sql"
	"errors"
	"slices"
	"testing"
)

// skillRowState reports whether an (agent, skill) row exists and whether it is
// enabled. The distinction is the whole point of this file: seedBuiltinSkillVisibility
// is insert-if-absent, so "never seeded" and "explicitly turned off" must be
// different states. If turning a skill off removes the row, the next start sees
// "never seeded" and resurrects it.
func skillRowState(t *testing.T, d *DB, agentID int64, skill string) (exists, enabled bool) {
	t.Helper()
	err := d.QueryRow(`SELECT enabled FROM agent_skill_visibility WHERE agent_id=$1 AND skill_name=$2`, agentID, skill).Scan(&enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false
	}
	if err != nil {
		t.Fatalf("read skill visibility row (%d, %s): %v", agentID, skill, err)
	}
	return true, enabled
}

// TestSkillVisibilityOffIsNotResurrectedBySeed pins the behaviour the seed policy
// comment already claims: a toggle-off survives the next startup.
//
// The seeded map is api-recon -> {pentest, worker}; the agents it names are
// restored in cleanup so running this suite against a live dev database leaves no
// changed tool surface behind.
func TestSkillVisibilityOffIsNotResurrectedBySeed(t *testing.T) {
	const skill = "api-recon"
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}

	// Every agent the seed touches is restored on the way out, because the skill
	// delete-path subtest below clears rows for all of them at once. The restores and
	// the Close are ONE cleanup, in that order: t.Cleanup runs last-in-first-out, so a
	// separate Close registered after these restores would shut the pool first and every
	// restore would then fail silently against a closed connection — the test would pass
	// while leaving the database changed.
	type agentState struct {
		id    int64
		names []string
	}
	var states []agentState
	for _, key := range []string{"auto", "pentest", "worker"} {
		ag, err := d.GetAgentByKey(key)
		if err != nil || ag == nil {
			t.Fatalf("agent %q missing: %v", key, err)
		}
		orig, err := d.AgentSkillNames(ag.ID)
		if err != nil {
			t.Fatalf("read original visibility for %q: %v", key, err)
		}
		states = append(states, agentState{id: ag.ID, names: orig})
	}
	t.Cleanup(func() {
		for _, st := range states {
			if err := d.SetAgentSkillVisibility(st.id, st.names); err != nil {
				t.Errorf("restore skill visibility for agent %d: %v", st.id, err)
			}
		}
		d.Close()
	})

	worker, err := d.GetAgentByKey("worker")
	if err != nil || worker == nil {
		t.Fatalf("worker agent missing: %v", err)
	}

	// Baseline: the skill is visible, and seeding again is a no-op (control).
	if err := d.ToggleSkillVisibility(worker.ID, skill, true); err != nil {
		t.Fatal(err)
	}
	if err := d.seedBuiltinSkillVisibility(); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if names, _ := d.AgentSkillNames(worker.ID); !slices.Contains(names, skill) {
		t.Fatalf("baseline: %s should be visible to worker after seeding, got %v", skill, names)
	}

	// Toggle-off must leave a disabled row behind...
	if err := d.ToggleSkillVisibility(worker.ID, skill, false); err != nil {
		t.Fatal(err)
	}
	if names, _ := d.AgentSkillNames(worker.ID); slices.Contains(names, skill) {
		t.Fatalf("after toggle-off %s is still visible: %v", skill, names)
	}
	exists, enabled := skillRowState(t, d, worker.ID, skill)
	if !exists {
		t.Fatalf("toggle-off deleted the %s row; an explicit off must be recorded, not erased "+
			"(otherwise the insert-if-absent seed cannot tell it apart from never-seeded)", skill)
	}
	if enabled {
		t.Fatalf("toggle-off left %s enabled=true", skill)
	}

	// ...and the next startup must respect it.
	if err := d.seedBuiltinSkillVisibility(); err != nil {
		t.Fatalf("seed after toggle-off: %v", err)
	}
	if names, _ := d.AgentSkillNames(worker.ID); slices.Contains(names, skill) {
		t.Fatalf("seed resurrected %s for worker after an explicit toggle-off: %v", skill, names)
	}

	// Same for the bulk setter: "this agent sees no skills" is an explicit choice,
	// so clearing must survive the next seed as well.
	if err := d.ToggleSkillVisibility(worker.ID, skill, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetAgentSkillVisibility(worker.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := d.seedBuiltinSkillVisibility(); err != nil {
		t.Fatalf("seed after clear: %v", err)
	}
	if names, _ := d.AgentSkillNames(worker.ID); len(names) != 0 {
		t.Fatalf("seed resurrected skills after SetAgentSkillVisibility(nil): %v", names)
	}

	// The skill-delete path is different on purpose: the skill is gone from disk, so
	// its rows go with it and a later re-install may seed it again as visible.
	if err := d.ToggleSkillVisibility(worker.ID, skill, true); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteSkillVisibility(skill); err != nil {
		t.Fatal(err)
	}
	if exists, _ := skillRowState(t, d, worker.ID, skill); exists {
		t.Fatalf("DeleteSkillVisibility left a %s row behind", skill)
	}
	if err := d.seedBuiltinSkillVisibility(); err != nil {
		t.Fatalf("seed after skill delete: %v", err)
	}
	if names, _ := d.AgentSkillNames(worker.ID); !slices.Contains(names, skill) {
		t.Fatalf("a deleted-then-seeded %s should be visible again, got %v", skill, names)
	}
}

// TestSsoIdpSeededVisibleForOffensiveRoles pins the onda 2.5 default visibility:
// after a fresh-boot seed, sso-idp is enabled for exactly the offensive roles
// (pentest, worker) and for no other agent.
func TestSsoIdpSeededVisibleForOffensiveRoles(t *testing.T) {
	const skill = "sso-idp"
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	if err := d.seedBuiltinSkillVisibility(); err != nil {
		t.Fatalf("seed: %v", err)
	}
	for _, key := range []string{"pentest", "worker"} {
		ag, err := d.GetAgentByKey(key)
		if err != nil || ag == nil {
			t.Fatalf("agent %q missing: %v", key, err)
		}
		exists, enabled := skillRowState(t, d, ag.ID, skill)
		if !exists || !enabled {
			t.Errorf("%s row for %s = (exists=%v, enabled=%v), want (true, true)", skill, key, exists, enabled)
		}
	}
	rows, err := d.Query(`SELECT a.key FROM agent_skill_visibility v JOIN agents a ON a.id = v.agent_id WHERE v.skill_name=$1 AND v.enabled ORDER BY a.key`, skill)
	if err != nil {
		t.Fatalf("query enabled %s rows: %v", skill, err)
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := []string{"pentest", "worker"}
	if !slices.Equal(keys, want) {
		t.Errorf("agents with %s enabled = %v, want exactly %v", skill, keys, want)
	}
}

// TestMoneyBundleSeededVisibleForOffensiveRoles pins the onda 7 T1 default
// visibility: the money/business bundle (payment-logic, role-baseline,
// waf-bypass, api-security, web-auth) ships visible for exactly the offensive
// roles (pentest, worker) and for no other agent. Same shape as the sso-idp
// and crypto-ws pins, plus the insert-if-absent guarantee for the new entries:
// an explicit toggle-off inside the bundle survives the next seed.
func TestMoneyBundleSeededVisibleForOffensiveRoles(t *testing.T) {
	bundle := []string{"payment-logic", "role-baseline", "waf-bypass", "api-security", "web-auth"}
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	worker, err := d.GetAgentByKey("worker")
	if err != nil || worker == nil {
		t.Fatalf("worker agent missing: %v", err)
	}
	// One cleanup, restores-then-Close (LIFO rule from the first test above).
	t.Cleanup(func() {
		if err := d.ToggleSkillVisibility(worker.ID, "payment-logic", true); err != nil {
			t.Errorf("restore payment-logic visibility: %v", err)
		}
		d.Close()
	})

	if err := d.seedBuiltinSkillVisibility(); err != nil {
		t.Fatalf("seed: %v", err)
	}
	for _, skill := range bundle {
		for _, key := range []string{"pentest", "worker"} {
			ag, err := d.GetAgentByKey(key)
			if err != nil || ag == nil {
				t.Fatalf("agent %q missing: %v", key, err)
			}
			exists, enabled := skillRowState(t, d, ag.ID, skill)
			if !exists || !enabled {
				t.Errorf("%s row for %s = (exists=%v, enabled=%v), want (true, true)", skill, key, exists, enabled)
			}
		}
		rows, err := d.Query(`SELECT a.key FROM agent_skill_visibility v JOIN agents a ON a.id = v.agent_id WHERE v.skill_name=$1 AND v.enabled ORDER BY a.key`, skill)
		if err != nil {
			t.Fatalf("query enabled %s rows: %v", skill, err)
		}
		var keys []string
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				t.Fatal(err)
			}
			keys = append(keys, k)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		rows.Close()
		want := []string{"pentest", "worker"}
		if !slices.Equal(keys, want) {
			t.Errorf("agents with %s enabled = %v, want exactly %v", skill, keys, want)
		}
	}

	// Insert-if-absent inside the NEW bundle: toggle-off survives re-seed.
	if err := d.ToggleSkillVisibility(worker.ID, "payment-logic", false); err != nil {
		t.Fatal(err)
	}
	if err := d.seedBuiltinSkillVisibility(); err != nil {
		t.Fatalf("re-seed after toggle-off: %v", err)
	}
	if names, _ := d.AgentSkillNames(worker.ID); slices.Contains(names, "payment-logic") {
		t.Errorf("seed resurrected payment-logic after an explicit toggle-off")
	}
}

// TestCryptoWsSeededVisibleForOffensiveRoles pins the onda 5 T6 default
// visibility: after a fresh-boot seed, crypto-ws is enabled for exactly the
// offensive roles (pentest, worker) and for no other agent (same shape as the
// sso-idp pin above).
func TestCryptoWsSeededVisibleForOffensiveRoles(t *testing.T) {
	const skill = "crypto-ws"
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	if err := d.seedBuiltinSkillVisibility(); err != nil {
		t.Fatalf("seed: %v", err)
	}
	for _, key := range []string{"pentest", "worker"} {
		ag, err := d.GetAgentByKey(key)
		if err != nil || ag == nil {
			t.Fatalf("agent %q missing: %v", key, err)
		}
		exists, enabled := skillRowState(t, d, ag.ID, skill)
		if !exists || !enabled {
			t.Errorf("%s row for %s = (exists=%v, enabled=%v), want (true, true)", skill, key, exists, enabled)
		}
	}
	rows, err := d.Query(`SELECT a.key FROM agent_skill_visibility v JOIN agents a ON a.id = v.agent_id WHERE v.skill_name=$1 AND v.enabled ORDER BY a.key`, skill)
	if err != nil {
		t.Fatalf("query enabled %s rows: %v", skill, err)
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := []string{"pentest", "worker"}
	if !slices.Equal(keys, want) {
		t.Errorf("agents with %s enabled = %v, want exactly %v", skill, keys, want)
	}
}

func TestBuiltinSkillVisibilityIncludesAndroidSurface(t *testing.T) {
	agents, ok := builtinSkillVisibility["android-surface"]
	if !ok {
		t.Fatalf("builtinSkillVisibility missing android-surface: %v", builtinSkillVisibility)
	}
	for _, want := range []string{"pentest", "worker"} {
		if !slices.Contains(agents, want) {
			t.Fatalf("builtinSkillVisibility[android-surface] = %v, want %q", agents, want)
		}
	}
}

// The device playbook is the second half of the Android workflow: a worker that
// sees android-surface must see android-device too, or the hand-off between the
// two skills names a skill it cannot load.
func TestBuiltinSkillVisibilityIncludesAndroidDevice(t *testing.T) {
	agents, ok := builtinSkillVisibility["android-device"]
	if !ok {
		t.Fatalf("builtinSkillVisibility missing android-device: %v", builtinSkillVisibility)
	}
	for _, want := range []string{"pentest", "worker"} {
		if !slices.Contains(agents, want) {
			t.Fatalf("builtinSkillVisibility[android-device] = %v, want %q", agents, want)
		}
	}
	if !slices.Equal(agents, builtinSkillVisibility["android-surface"]) {
		t.Fatalf("android-device is visible to %v, android-surface to %v: the two must match",
			agents, builtinSkillVisibility["android-surface"])
	}
}

func TestAndroidSurfaceSkillVisibilitySeedAndToggleOff(t *testing.T) {
	testSkillVisibilitySeedAndToggleOff(t, "android-surface")
}

func TestAndroidDeviceSkillVisibilitySeedAndToggleOff(t *testing.T) {
	testSkillVisibilitySeedAndToggleOff(t, "android-device")
}

// testSkillVisibilitySeedAndToggleOff checks, for one built-in skill, that
// startup seeding binds it to pentest and worker and that an explicit
// toggle-off survives the next seed.
func testSkillVisibilitySeedAndToggleOff(t *testing.T, skill string) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	type agentState struct {
		id    int64
		names []string
	}
	var states []agentState
	for _, key := range []string{"pentest", "worker"} {
		ag, err := d.GetAgentByKey(key)
		if err != nil || ag == nil {
			t.Fatalf("agent %q missing: %v", key, err)
		}
		orig, err := d.AgentSkillNames(ag.ID)
		if err != nil {
			t.Fatalf("read original visibility for %q: %v", key, err)
		}
		states = append(states, agentState{id: ag.ID, names: orig})
	}
	t.Cleanup(func() {
		for _, st := range states {
			if err := d.SetAgentSkillVisibility(st.id, st.names); err != nil {
				t.Errorf("restore skill visibility for agent %d: %v", st.id, err)
			}
		}
		d.Close()
	})

	// Simulate an existing DB upgraded to a release that ships the skill as
	// visible by default: deleting rows leaves "never seeded", and startup
	// seeding must bind both pentest and worker.
	if err := d.DeleteSkillVisibility(skill); err != nil {
		t.Fatal(err)
	}
	if err := d.seedBuiltinSkillVisibility(); err != nil {
		t.Fatalf("seedBuiltinSkillVisibility: %v", err)
	}
	for _, key := range []string{"pentest", "worker"} {
		ag, err := d.GetAgentByKey(key)
		if err != nil || ag == nil {
			t.Fatalf("agent %q missing: %v", key, err)
		}
		names, err := d.AgentSkillNames(ag.ID)
		if err != nil {
			t.Fatalf("AgentSkillNames(%q): %v", key, err)
		}
		if !slices.Contains(names, skill) {
			t.Fatalf("agent %q missing %s after seed: %v", key, skill, names)
		}
	}

	// Explicit toggle-off must still be respected across restarts.
	worker, err := d.GetAgentByKey("worker")
	if err != nil || worker == nil {
		t.Fatalf("worker agent missing: %v", err)
	}
	if err := d.ToggleSkillVisibility(worker.ID, skill, false); err != nil {
		t.Fatal(err)
	}
	if err := d.seedBuiltinSkillVisibility(); err != nil {
		t.Fatalf("seed after toggle-off: %v", err)
	}
	if names, _ := d.AgentSkillNames(worker.ID); slices.Contains(names, skill) {
		t.Fatalf("seed resurrected %s for worker after toggle-off: %v", skill, names)
	}
}
