import assert from "node:assert/strict";
import test from "node:test";

const { mockHandle } = await import("./handler.ts");

test("mock preset task carries label, customized flag and bundle, synced on Turbo edits", async () => {
  const presets = await mockHandle("GET", "/scenario-presets");
  assert.deepEqual(
    presets.presets.map((preset) => preset.name),
    ["lab", "client", "bug_bounty"],
  );

  // Untouched bundle values: not customized.
  const plain = await mockHandle(
    "POST",
    "/tasks",
    JSON.stringify({
      description: "demo",
      goal: "fixture",
      turbo: false,
      timeout_seconds: 14400,
      scenario_preset: "client",
    }),
  );
  assert.equal(plain.scenario_preset, "client");
  assert.equal(plain.scenario_preset_label, "Client engagement");
  assert.equal(plain.scenario_preset_customized, false);
  assert.equal(plain.scenario_preset_bundle.timeout_seconds, 14400);
  assert.equal(plain.turbo, false);

  // Clearing the timeout to no limit is an explicit deviation.
  const cleared = await mockHandle(
    "POST",
    "/tasks",
    JSON.stringify({
      description: "demo",
      goal: "fixture",
      turbo: false,
      timeout_seconds: 0,
      scenario_preset: "bug_bounty",
    }),
  );
  assert.equal(cleared.scenario_preset_label, "Bug bounty (customized)");
  assert.equal(cleared.scenario_preset_customized, true);
  assert.equal(cleared.scenario_preset_bundle.timeout_seconds, 0);

  // A Turbo flip after creation keeps the metadata in sync.
  const flipped = await mockHandle("PATCH", `/tasks/${plain.id}`, JSON.stringify({ turbo: true }));
  assert.equal(flipped.scenario_preset_label, "Client engagement (customized)");
  assert.equal(flipped.scenario_preset_customized, true);
  assert.equal(flipped.scenario_preset_bundle.turbo, true);

  // No preset: no scenario metadata, as before.
  const none = await mockHandle(
    "POST",
    "/tasks",
    JSON.stringify({
      description: "demo",
      goal: "fixture",
      turbo: true,
      timeout_seconds: 0,
    }),
  );
  assert.equal(none.scenario_preset, undefined);
  assert.equal(none.scenario_preset_label, undefined);
  assert.equal(none.scenario_preset_bundle, undefined);
});
