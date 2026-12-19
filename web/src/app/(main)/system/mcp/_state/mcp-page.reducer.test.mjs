import { mcpConnectionState, setHeader } from "./mcp-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("setHeader replaces a header by case-insensitive name", () => {
  // A raw editor may hold "authorization"; the structured field must replace
  // it, not add a second entry whose winner depends on map order.
  assert.deepEqual(setHeader({ authorization: "old", "X-Other": "1" }, "Authorization", "Bearer new"), {
    "X-Other": "1",
    Authorization: "Bearer new",
  });
  assert.deepEqual(setHeader({}, "X-API-Key", "k"), { "X-API-Key": "k" });
});

test("stdio MCPs show agent access while the sandbox is required", () => {
  // The panel never starts a stdio MCP in required mode, so its health columns
  // are not a connection state - even a recorded failure is not "down".
  assert.equal(mcpConnectionState({ transport: "stdio", last_connect_ok: null }, true), "agent_access");
  assert.equal(mcpConnectionState({ transport: "stdio", last_connect_ok: false }, true), "agent_access");
  // Remote MCPs are dialled by the panel, so their health still decides.
  assert.equal(mcpConnectionState({ transport: "http", last_connect_ok: true }, true), "ok");
  assert.equal(mcpConnectionState({ transport: "sse", last_connect_ok: false }, true), "down");
});

test("with the sandbox off the recorded health decides", () => {
  assert.equal(mcpConnectionState({ transport: "stdio", last_connect_ok: true }, false), "ok");
  assert.equal(mcpConnectionState({ transport: "stdio", last_connect_ok: false }, false), "down");
  assert.equal(mcpConnectionState({ transport: "stdio", last_connect_ok: null }, false), "unknown");
});
