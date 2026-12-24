import {
  createTaskSheetReducer,
  initialCreateTaskSheetState,
  scenarioPresetCustomized,
} from "./create-task-sheet.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialCreateTaskSheetState) => actions.reduce(createTaskSheetReducer, state);

test("defaults to goal mode with web_api profile, coverage enabled, and turbo enabled", () => {
  assert.equal(initialCreateTaskSheetState.form.taskMode, "goal");
  assert.equal(initialCreateTaskSheetState.form.coverageProfile, "web_api");
  assert.equal(initialCreateTaskSheetState.form.coverageEnabled, true);
  assert.equal(initialCreateTaskSheetState.form.turbo, true);
});

test("switching to coverage mode forces coverageEnabled on; disabling coverage resets mode to goal", () => {
  const s1 = reduce([
    { type: "formFieldChanged", patch: { coverageEnabled: false } },
    { type: "formFieldChanged", patch: { taskMode: "coverage", coverageProfile: "auth_access" } },
  ]);
  assert.equal(s1.form.taskMode, "coverage");
  assert.equal(s1.form.coverageEnabled, true);
  assert.equal(s1.form.coverageProfile, "auth_access");

  const s2 = reduce([{ type: "formFieldChanged", patch: { coverageEnabled: false } }], s1);
  assert.equal(s2.form.coverageEnabled, false);
  assert.equal(s2.form.taskMode, "goal");
});

test("taskCreated resets taskMode, coverageProfile, and turbo to defaults", () => {
  const s = reduce([
    { type: "openChanged", open: true },
    { type: "formFieldChanged", patch: { taskMode: "coverage", coverageProfile: "recon_surface", turbo: false } },
    { type: "taskCreated" },
  ]);
  assert.equal(s.open, false);
  assert.equal(s.form.taskMode, "goal");
  assert.equal(s.form.coverageProfile, "web_api");
  assert.equal(s.form.turbo, true);
});

test("android_apk coverage profile can be selected and resets on taskCreated", () => {
  const selected = reduce([
    { type: "formFieldChanged", patch: { taskMode: "coverage", coverageProfile: "android_apk" } },
  ]);
  assert.equal(selected.form.taskMode, "coverage");
  assert.equal(selected.form.coverageProfile, "android_apk");
  assert.equal(selected.form.coverageEnabled, true);

  const reset = reduce([{ type: "taskCreated" }], selected);
  assert.equal(reset.form.coverageProfile, "web_api");
});

test("selecting a scenario preset fills turbo and timeout from its bundle", () => {
  const presets = [
    {
      name: "client",
      label: "Client engagement",
      description: "",
      bundle: {
        noise_profile: "quiet",
        turbo: false,
        timeout_seconds: 14400,
        budget_task_tokens: 1000000,
        budget_task_turns: 200,
        budget_task_cost_micros: 0,
        budget_intent_tokens: 200000,
        budget_intent_turns: 30,
        budget_intent_cost_micros: 0,
      },
    },
    {
      name: "lab",
      label: "Lab",
      description: "",
      bundle: {
        noise_profile: "aggressive",
        turbo: true,
        timeout_seconds: 0,
        budget_task_tokens: 5000000,
        budget_task_turns: 500,
        budget_task_cost_micros: 0,
        budget_intent_tokens: 500000,
        budget_intent_turns: 50,
        budget_intent_cost_micros: 0,
      },
    },
  ];
  assert.equal(initialCreateTaskSheetState.form.scenarioPreset, "");
  const client = reduce([
    { type: "presetsLoaded", presets },
    { type: "formFieldChanged", patch: { scenarioPreset: "client" } },
  ]);
  assert.equal(client.form.scenarioPreset, "client");
  assert.equal(client.form.turbo, false);
  assert.equal(client.form.timeoutMin, "240");
  // Editing afterwards is allowed; the backend marks the preset customized.
  const edited = reduce([{ type: "formFieldChanged", patch: { turbo: true } }], client);
  assert.equal(edited.form.turbo, true);
  assert.equal(edited.form.scenarioPreset, "client");
  const lab = reduce([{ type: "formFieldChanged", patch: { scenarioPreset: "lab" } }], client);
  assert.equal(lab.form.turbo, true);
  assert.equal(lab.form.timeoutMin, "");
  const reset = reduce([{ type: "taskCreated" }], lab);
  assert.equal(reset.form.scenarioPreset, "");
});

test("scenarioPresetCustomized compares the editable form values with the bundle", () => {
  const client = {
    name: "client",
    label: "Client engagement",
    description: "",
    bundle: { noise_profile: "quiet", turbo: false, timeout_seconds: 14400 },
  };
  assert.equal(scenarioPresetCustomized(undefined, { turbo: true, timeoutMin: "" }), false);
  assert.equal(scenarioPresetCustomized(client, { turbo: false, timeoutMin: "240" }), false);
  // Enabling Turbo or clearing/editing the timeout deviates from the bundle.
  assert.equal(scenarioPresetCustomized(client, { turbo: true, timeoutMin: "240" }), true);
  assert.equal(scenarioPresetCustomized(client, { turbo: false, timeoutMin: "" }), true);
  assert.equal(scenarioPresetCustomized(client, { turbo: false, timeoutMin: "60" }), true);
});
