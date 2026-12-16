import { agentTriggersTabReducer, createAgentTriggersTabState } from "./agent-triggers-tab.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = createAgentTriggersTabState()) => actions.reduce(agentTriggersTabReducer, state);

const _trigger = {
  id: 9,
  enabled: false,
  interval_sec: 0,
  on_finding: true,
  on_goal_met: false,
  on_task_timeout: false,
  on_tool_call: true,
  on_task_create: false,
  interval_message: "",
  finding_message: "found",
  goal_message: "",
  task_timeout_message: "",
  tool_call_message: "called",
  task_create_message: "",
  tool_names: null,
};

test("behaviorSynced updates untouched values, keeps edits and is a no-op when unchanged", () => {
  const s = createAgentTriggersTabState();
  assert.equal(agentTriggersTabReducer(s, { type: "behaviorSynced", policy: {} }), s);
  const synced = reduce(
    [
      { type: "behaviorChanged", patch: { maxParallel: "12" } },
      { type: "behaviorSynced", policy: { trigger_run_mode: "parallel" } },
    ],
    s,
  );
  assert.equal(synced.behavior.maxParallel, "12");
  assert.equal(synced.behavior.runMode, "parallel");
});

test("a rejected policy goes back to the saved one unless it was changed again", () => {
  const rejected = { type: "behaviorRejected", rejected: { mergeMode: "none" } };
  const once = [{ type: "behaviorChanged", patch: { mergeMode: "none" } }];
  assert.equal(reduce([...once, rejected]).behavior.mergeMode, "all");
  const twice = [...once, { type: "behaviorChanged", patch: { mergeMode: "by_task" } }];
  assert.equal(reduce([...twice, rejected]).behavior.mergeMode, "by_task");
});
