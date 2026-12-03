import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

const webRoot = fileURLToPath(new URL("..", import.meta.url));
const themePath = fileURLToPath(new URL("../src/lib/preferences/theme.ts", import.meta.url));

function generatePresets() {
  execFileSync("npm", ["run", "generate:presets"], { cwd: webRoot, stdio: "pipe" });
}

test("theme preset generation keeps the default label translated and idempotent", () => {
  const original = readFileSync(themePath, "utf8");
  try {
    generatePresets();
    const first = readFileSync(themePath, "utf8");
    const generatedBlock = first.match(
      /\/\/ --- generated:themePresets:start ---([\s\S]*?)\/\/ --- generated:themePresets:end ---/,
    )?.[1];

    assert.ok(generatedBlock, "theme preset generated block is missing");
    assert.match(
      generatedBlock,
      /\{\s*label:\s*t\("Default"\),\s*value:\s*"default",/,
      'the default preset label must be emitted as t("Default")',
    );

    generatePresets();
    assert.equal(readFileSync(themePath, "utf8"), first, "preset generation must be idempotent");
  } finally {
    writeFileSync(themePath, original, "utf8");
  }
});
