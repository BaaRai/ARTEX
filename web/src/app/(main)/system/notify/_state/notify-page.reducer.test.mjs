import { initNotifyPageState, notifyPageReducer } from "./notify-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const form = (kind) => ({
  name: "",
  kind,
  mode: "realtime",
  enabled: true,
  ratePerMin: "",
  config: {},
  minSeverity: "",
  includeText: "",
  excludeText: "",
  taskIDsText: "",
  assetIDsText: "",
  onStatusChange: false,
});
const initial = initNotifyPageState(form("dingtalk"));
const reduce = (actions, state = initial) => actions.reduce(notifyPageReducer, state);

test("config fields merge into the form config", () => {
  const s = reduce([
    { type: "formConfigChanged", key: "a", value: 1 },
    { type: "formConfigChanged", key: "b", value: true },
  ]);
  assert.deepEqual(s.editor.form.config, { a: 1, b: true });
});
