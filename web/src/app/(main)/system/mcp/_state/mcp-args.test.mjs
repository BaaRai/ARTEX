import assert from "node:assert/strict";
import test from "node:test";

import { formatMcpArgs, parseMcpArgs } from "./mcp-args.ts";

test("round-trips plain args, spaces, quotes, backslashes, and empty args", () => {
  const cases = [
    [],
    ["-y", "@modelcontextprotocol/server-filesystem", "/tmp/my dir"],
    ["--config", "/path/with spaces/file \"1\".json", ""],
    ["--win", "C:\\Program Files\\Tool\\app.exe", "it's ok"],
    ["--script", "console.log('a b');"],
  ];

  for (const args of cases) {
    const formatted = formatMcpArgs(args);
    const parsed = parseMcpArgs(formatted);
    assert.deepEqual(parsed, { ok: true, args });
  }
});

test("supports unquoted backslash escapes and single-quoted literals", () => {
  assert.deepEqual(parseMcpArgs("foo\\ bar 'baz qux' --flag=1"), {
    ok: true,
    args: ["foo bar", "baz qux", "--flag=1"],
  });
  assert.deepEqual(parseMcpArgs("   \t  \n  "), { ok: true, args: [] });
});

test("fails loudly on unclosed quotes and trailing backslashes", () => {
  assert.equal(parseMcpArgs('"unclosed').ok, false);
  assert.equal(parseMcpArgs("'unclosed").ok, false);
  assert.equal(parseMcpArgs("trailing\\").ok, false);
  assert.equal(parseMcpArgs('"trailing\\').ok, false);
});
