import {
  CONVERSATION_LIST_PAGE,
  chatPageReducer,
  initChatPageState,
  withStartedConversation,
} from "./chat-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const conv = (id, agent_key = "auto", pinned = false) => ({ id, agent_key, pinned });
const reduce = (actions, state = initChatPageState()) => actions.reduce(chatPageReducer, state);
test("a started conversation is inserted above the first unpinned row", () => {
  assert.deepEqual(
    withStartedConversation([conv(1, "auto", true), conv(2), conv(3)], conv(9)).map((c) => c.id),
    [1, 9, 2, 3],
  );
  const s = reduce([{ type: "conversationStarted", conversation: conv(9), pending: { input: "hi" } }]);
  assert.deepEqual(s.pendingByConv[9], { input: "hi" });
});

test("a started conversation clears a filter that would hide it", () => {
  const s = reduce([
    { type: "agentFilterChanged", agentFilter: "web" },
    { type: "conversationStarted", conversation: conv(4, "auto") },
  ]);
  assert.equal(s.sidebar.agentFilter, null);
});

test("changing the agent filter resets paging, selection, dialog and rename", () => {
  const s = reduce([
    { type: "moreConversationsShown" },
    { type: "selection/set", ids: [1, 2] },
    { type: "bulkDeleteOpenChanged", open: true },
    { type: "renameChanged", patch: { id: 1, text: "old" } },
    { type: "agentFilterChanged", agentFilter: "auto" },
  ]);
  assert.equal(s.sidebar.visibleCount, CONVERSATION_LIST_PAGE);
  assert.equal(s.selection.size, 0);
  assert.equal(s.bulkDeleteOpen, false);
  assert.equal(s.rename.id, null);
  assert.equal(s.rename.text, "old");
});

test("deleting a conversation unchecks it; deleting an unchecked one keeps the state", () => {
  const s = reduce([
    { type: "selection/set", ids: [1, 2] },
    { type: "conversationDeleted", id: 2 },
  ]);
  assert.deepEqual([...s.selection], [1]);
  assert.equal(chatPageReducer(s, { type: "conversationDeleted", id: 7 }), s);
});

test("bulk delete keeps selection mode only when some deletes failed", () => {
  const base = reduce([
    { type: "selectionModeEntered" },
    { type: "selection/set", ids: [1, 2, 3] },
    { type: "bulkDeleteOpenChanged", open: true },
  ]);
  const partial = chatPageReducer(base, { type: "bulkDeleteSettled", deleted: [1, 2], allSucceeded: false });
  assert.deepEqual([...partial.selection], [3]);
  assert.equal(partial.selectionMode, true);
  assert.equal(partial.bulkDeleteOpen, false);
  const full = chatPageReducer(base, { type: "bulkDeleteSettled", deleted: [1, 2, 3], allSucceeded: true });
  assert.equal(full.selectionMode, false);
  assert.equal(full.selection.size, 0);
});
