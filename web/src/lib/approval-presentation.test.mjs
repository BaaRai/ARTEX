import {
  approvalArgumentsPreview,
  approvalCommand,
  approvalInputSearchText,
  approvalReason,
  approvalTitle,
} from "./approval-presentation.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("promotes a structured title and removes it from the reason body", () => {
  const reason =
    "Title: Review HTTP request to api.example.test:443\nAction: Send an HTTP request.\nReason: Approval is required.";
  assert.equal(approvalTitle({ tool_name: "WebFetch", reason }), "Review HTTP request to api.example.test:443");
  assert.equal(approvalReason(reason), "Action: Send an HTTP request.\nReason: Approval is required.");
});

test("uses action-specific titles for legacy rows without changing their reasons", () => {
  assert.equal(approvalTitle({ tool_name: "Bash", reason: "rule requires approval" }), "Review shell command");
  assert.equal(approvalTitle({ tool_name: "bash", reason: "rule requires approval" }), "Review shell command");
  assert.equal(approvalTitle({ tool_name: "py_exec", reason: "rule requires approval" }), "Review Python code");
  assert.equal(approvalTitle({ tool_name: "WebFetch", reason: "manual review" }), "Review HTTP request");
  assert.equal(
    approvalTitle({ tool_name: "mcp__db__query", reason: "manual review" }),
    "Review mcp__db__query request",
  );
  assert.equal(approvalReason("rule requires approval"), "rule requires approval");
});

test("removes a promoted title before stripping the model preview prefix", () => {
  const reason = "Title: Review shell command\n[model] Approval is required.";
  assert.equal(approvalReason(reason).replace(/^\[model\]\s*/, ""), "Approval is required.");
});

test("approvalCommand prefers non-empty effective_command over raw tool_input fields", () => {
  // Case-colliding or wrapped command: server effective_command wins over raw tool_input.command.
  assert.equal(
    approvalCommand({
      tool_name: "Bash",
      tool_input: { command: "echo safe", Command: "rm -rf /srv/data" },
      effective_command: "rm -rf /srv/data",
    }),
    "rm -rf /srv/data",
  );
  // ExecuteExtraTool / shell_send where raw tool_input has no top-level command field.
  assert.equal(
    approvalCommand({
      tool_name: "ExecuteExtraTool",
      tool_input: { tool: "Bash", input: { command: "id" } },
      effective_command: "id",
    }),
    "id",
  );
  // Detail effective_command is used when the initial row predates or omits it.
  assert.equal(
    approvalCommand(
      { tool_name: "Bash", tool_input: { command: "echo safe" } },
      { tool_name: "Bash", effective_command: "id" },
    ),
    "id",
  );
});

test("approvalCommand falls back to raw tool_input extraction when effective_command is absent or empty", () => {
  assert.equal(approvalCommand({ tool_name: "Bash", tool_input: { command: "ls -la" } }), "ls -la");
  assert.equal(
    approvalCommand({ tool_name: "Bash", tool_input: { command: "ls -la" }, effective_command: "" }),
    "ls -la",
  );
  assert.equal(approvalCommand({ tool_name: "py_exec", tool_input: { code: "print(1)" } }), "print(1)");
  assert.equal(approvalCommand({ tool_name: "WebFetch", tool_input: { url: "https://example.test" } }), undefined);
});

test("approvalArgumentsPreview prefers effective_command and falls back to serialized tool_input", () => {
  assert.equal(
    approvalArgumentsPreview({
      tool_name: "Bash",
      tool_input: { command: "echo safe", Command: "id" },
      effective_command: "id",
    }),
    "id",
  );
  assert.equal(
    approvalArgumentsPreview({
      tool_name: "WebFetch",
      tool_input: { url: "https://example.test" },
    }),
    '{"url":"https://example.test"}',
  );
});

test("search text carries decoded values, also nested ones", () => {
  const input = { path: "C:\\Users\\alice.txt", opts: [{ note: 'say "hi"', port: 8443, tls: null }] };
  const text = approvalInputSearchText(input, "");
  for (const part of ["C:\\Users\\alice.txt", 'say "hi"', "note", "8443", "null"]) assert.ok(text.includes(part), part);
  assert.equal(approvalInputSearchText(undefined, '"a": 1'), "");
});

test("JSON delimiters are searchable only with a quoted key", () => {
  const input = { command: "id", port: 80 };
  const matches = (query) => approvalInputSearchText(input, query).includes(query);
  assert.equal(matches('"'), false);
  assert.equal(matches('"id"'), false);
  assert.equal(matches('"command": "id"'), true);
  assert.equal(matches('"port": 80'), true);
  // Nested values read as PostgreSQL prints jsonb: shorter keys first, then bytewise.
  const nested = { opts: { port: 80, b: 1, a: [80, 443] }, path: "C:\\Users", empty: {} };
  for (const query of ['"opts": {"a": [80, 443], "b": 1, "port": 80}', '"path": "C:\\Users"', '"empty": {}'])
    assert.ok(approvalInputSearchText(nested, query).includes(query), query);
});

test("search text of a deeply nested input does not overflow the stack", () => {
  let input = 1;
  for (let i = 0; i < 9000; i++) input = i % 2 ? [input] : { a: input };
  const row = { tool: "deep", input };
  assert.ok(approvalInputSearchText(row, "deep").includes("deep"));
  assert.ok(approvalInputSearchText(row, '"tool": "deep"').includes('"tool": "deep"'));
});
