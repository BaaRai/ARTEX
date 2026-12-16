import { initialTamperHooksPanelState, tamperHooksPanelReducer } from "./tamper-hooks-panel.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const rest = {
  phase: "request",
  methods: "",
  urlRegex: "",
  headers: "",
  bodyRegex: "",
  status: "",
  respHeaders: "",
  respBodyRegex: "",
};
const base = { ...rest, name: "n1", priority: "1", host: "a.test", source: "v1" };
const next = { ...rest, name: "n2", priority: "2", host: "*", source: "v2" };
const rebase = (edits) =>
  tamperHooksPanelReducer(
    { ...initialTamperHooksPanelState, editor: { ...base, ...edits } },
    { type: "editorRebased", base, next },
  ).editor;

test("an edited hook keeps its own source and matchers together", () => {
  assert.deepEqual(rebase({ source: "mine" }), { ...next, host: "a.test", source: "mine" });
  assert.deepEqual(rebase({ name: "mine" }), { ...next, name: "mine" });
});
