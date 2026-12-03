import { chatBridgePageReducer, initialChatBridgePageState } from "./chat-bridge-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const bridge = {
  kind: "telegram",
  enabled: true,
  config: { base_url: "" },
  allowed_chats: ["1"],
  status: { state: "running" },
};
const reduce = (actions, state = initialChatBridgePageState) => actions.reduce(chatBridgePageReducer, state);

test("an unchanged status poll keeps the same state", () => {
  const s = reduce([{ type: "bridgeLoaded", bridge, resetForm: true }]);
  assert.equal(reduce([{ type: "bridgeLoaded", bridge: structuredClone(bridge), resetForm: false }], s), s);
});

test("a changed status poll updates the bridge but keeps what the operator typed", () => {
  const typed = reduce([
    { type: "bridgeLoaded", bridge, resetForm: true },
    { type: "formChanged", patch: { chats: "1\n2" } },
  ]);
  const polled = reduce(
    [{ type: "bridgeLoaded", bridge: { ...bridge, status: { state: "error" } }, resetForm: false }],
    typed,
  );
  assert.equal(polled.bridge.status.state, "error");
  assert.equal(polled.form.chats, "1\n2");
});
