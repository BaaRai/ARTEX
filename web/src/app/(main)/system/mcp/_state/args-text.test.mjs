import { argsToText, parseArgsText } from "@/app/(main)/system/mcp/_state/args-text";

import assert from "node:assert/strict";
import test from "node:test";

test("arguments with spaces round-trip", () => {
  const argv = ["-y", "@playwright/mcp", "--user-data-dir", "C:\\a b\\profile", 'say "hi"'];
  assert.deepEqual(parseArgsText(argsToText(argv)), argv);
});

test("quoting forms", () => {
  assert.deepEqual(parseArgsText(`a "b c" 'd e' f\\ g`), ["a", "b c", "d e", "f\\", "g"]);
  assert.deepEqual(parseArgsText(`--x=""`), ["--x="]);
  assert.deepEqual(parseArgsText(""), []);
});
