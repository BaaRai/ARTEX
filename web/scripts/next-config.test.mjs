import { createNextConfig, parseBuildCpus } from "../next.config.mjs";
import {
  buildNodeTestArgs,
  parseCliArgs,
  parseTestScripts,
  runTests,
  splitChainedCommands,
  tokenizeCommand,
} from "./run-tests.mjs";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const WEB_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const NEXT_CONFIG_URL = pathToFileURL(path.join(WEB_DIR, "next.config.mjs")).href;
const RUN_TESTS_PATH = path.join(WEB_DIR, "scripts/run-tests.mjs");

test("parseBuildCpus accepts valid positive integers in 1..64 and ignores invalid inputs", () => {
  assert.equal(parseBuildCpus(undefined), undefined);
  assert.equal(parseBuildCpus(""), undefined);
  assert.equal(parseBuildCpus("   "), undefined);
  assert.equal(parseBuildCpus("0"), undefined);
  assert.equal(parseBuildCpus("-1"), undefined);
  assert.equal(parseBuildCpus("-2"), undefined);
  assert.equal(parseBuildCpus("65"), undefined);
  assert.equal(parseBuildCpus("999"), undefined);
  assert.equal(parseBuildCpus("abc"), undefined);
  assert.equal(parseBuildCpus("1.5"), undefined);
  assert.equal(parseBuildCpus("2cores"), undefined);
  assert.equal(parseBuildCpus("1e2"), undefined);
  assert.equal(parseBuildCpus("+2"), undefined);

  assert.equal(parseBuildCpus("1"), 1);
  assert.equal(parseBuildCpus(" 4 "), 4);
  assert.equal(parseBuildCpus("64"), 64);
});

test("createNextConfig sets experimental.cpus only when NEXT_BUILD_CPUS is valid", () => {
  const unset = createNextConfig({});
  assert.equal(Object.hasOwn(unset, "experimental"), false);

  const valid = createNextConfig({ NEXT_BUILD_CPUS: "1" });
  assert.deepEqual(valid.experimental, { cpus: 1 });

  for (const bad of ["", "0", "-2", "abc", "999"]) {
    const cfg = createNextConfig({ NEXT_BUILD_CPUS: bad });
    assert.equal(Object.hasOwn(cfg, "experimental"), false, `expected invalid NEXT_BUILD_CPUS=${bad} to be ignored`);
  }
});

test("createNextConfig preserves NEXT_EXPORT, NEXT_PUBLIC_MOCK, and dev rewrite behavior", async () => {
  const exported = createNextConfig({
    NEXT_EXPORT: "1",
    NEXT_BUILD_CPUS: "1",
    NODE_ENV: "production",
  });
  assert.equal(exported.output, "export");
  assert.deepEqual(exported.images, { unoptimized: true });
  assert.equal(exported.trailingSlash, true);
  assert.equal(exported.rewrites, undefined);
  assert.deepEqual(exported.experimental, { cpus: 1 });
  assert.equal(exported.compiler.removeConsole, true);

  const mock = createNextConfig({ NEXT_PUBLIC_MOCK: "1" });
  assert.equal(mock.output, undefined);
  assert.deepEqual(mock.images, { unoptimized: true });
  assert.equal(mock.rewrites, undefined);
  assert.equal(Object.hasOwn(mock, "experimental"), false);

  const exportWins = createNextConfig({ NEXT_EXPORT: "1", NEXT_PUBLIC_MOCK: "1" });
  assert.equal(exportWins.output, "export");
  assert.equal(exportWins.trailingSlash, true);

  const dev = createNextConfig({ AUTOPENTEST_API: "http://127.0.0.1:9999" });
  assert.equal(dev.output, undefined);
  assert.equal(typeof dev.rewrites, "function");
  assert.deepEqual(await dev.rewrites(), [{ source: "/api/:path*", destination: "http://127.0.0.1:9999/api/:path*" }]);
  assert.equal(dev.compiler.removeConsole, false);
});

test("default export of next.config.mjs reflects process.env.NEXT_BUILD_CPUS at load time", () => {
  const probe = `import cfg from ${JSON.stringify(NEXT_CONFIG_URL)}; console.log(JSON.stringify({ output: cfg.output ?? null, experimental: cfg.experimental ?? null }));`;

  const withCpus = spawnSync(process.execPath, ["--input-type=module", "-e", probe], {
    cwd: WEB_DIR,
    env: { ...process.env, NEXT_EXPORT: "1", NEXT_BUILD_CPUS: "1" },
    encoding: "utf8",
  });
  assert.equal(withCpus.status, 0, withCpus.stderr);
  assert.deepEqual(JSON.parse(withCpus.stdout.trim()), { output: "export", experimental: { cpus: 1 } });

  const envWithout = { ...process.env };
  delete envWithout.NEXT_EXPORT;
  delete envWithout.NEXT_PUBLIC_MOCK;
  delete envWithout.NEXT_BUILD_CPUS;
  const withoutCpus = spawnSync(process.execPath, ["--input-type=module", "-e", probe], {
    cwd: WEB_DIR,
    env: envWithout,
    encoding: "utf8",
  });
  assert.equal(withoutCpus.status, 0, withoutCpus.stderr);
  assert.deepEqual(JSON.parse(withoutCpus.stdout.trim()), { output: null, experimental: null });
});

test("splitChainedCommands and tokenizeCommand handle quoted globs, parentheses, and &&", () => {
  assert.deepEqual(splitChainedCommands('node scripts/check-i18n.mjs && node --test "a && b.test.mjs"'), [
    "node scripts/check-i18n.mjs",
    'node --test "a && b.test.mjs"',
  ]);
  assert.deepEqual(
    tokenizeCommand(
      'node --import ./scripts/register-alias.mjs --test "src/app/(main)/system/notify/_components/*.test.mjs" src/lib/utils.test.mjs',
    ),
    [
      "node",
      "--import",
      "./scripts/register-alias.mjs",
      "--test",
      "src/app/(main)/system/notify/_components/*.test.mjs",
      "src/lib/utils.test.mjs",
    ],
  );
});

test("parseTestScripts discovers every test:* script in web/package.json with zero dropped targets", () => {
  const pkg = JSON.parse(readFileSync(path.join(WEB_DIR, "package.json"), "utf8"));
  const expectedScripts = Object.keys(pkg.scripts).filter((name) => name.startsWith("test:"));
  assert.ok(expectedScripts.length >= 26, `expected at least 26 test:* scripts, found ${expectedScripts.length}`);

  const plan = parseTestScripts(pkg.scripts);
  assert.deepEqual(plan.scripts, expectedScripts);
  assert.deepEqual(plan.extraCommands, []);
  assert.deepEqual(plan.imports, ["./scripts/register-alias.mjs"]);
  assert.deepEqual(plan.validators, [{ script: "test:i18n", args: ["scripts/check-i18n.mjs"] }]);
  assert.equal(plan.suites.length, expectedScripts.length);

  // Confirm every concrete file or glob declared in any test:* script is preserved.
  const expectedTargets = new Set();
  for (const name of expectedScripts) {
    for (const segment of splitChainedCommands(pkg.scripts[name])) {
      const tokens = tokenizeCommand(segment);
      const testFlagIndex = tokens.indexOf("--test");
      if (testFlagIndex === -1) continue;
      for (const token of tokens.slice(testFlagIndex + 1)) {
        if (!token.startsWith("-")) expectedTargets.add(token);
      }
    }
  }
  assert.deepEqual(new Set(plan.testTargets), expectedTargets);

  // Every concrete file target exists on disk, and every glob resolves to real test files.
  const allSrcFiles = readdirSync(path.join(WEB_DIR, "src"), { recursive: true }).map(
    (entry) => `src/${String(entry).split(path.sep).join("/")}`,
  );
  for (const target of plan.testTargets) {
    if (!target.includes("*")) {
      assert.ok(existsSync(path.join(WEB_DIR, target)), `missing test target: ${target}`);
      continue;
    }
    const regex = new RegExp(
      `^${target
        .replace(/[.+?^${}()|[\]\\]/g, "\\$&")
        .replace(/\*\*\//g, "(?:.*/)?")
        .replace(/\*/g, "[^/]*")}$`,
    );
    const matches = allSrcFiles.filter((file) => regex.test(file));
    assert.ok(matches.length > 0, `glob matched no files: ${target}`);
  }

  const nodeArgs = buildNodeTestArgs(plan, { concurrency: 4 });
  assert.deepEqual(nodeArgs.slice(0, 4), [
    "--import",
    "./scripts/register-alias.mjs",
    "--test",
    "--test-concurrency=4",
  ]);
  assert.deepEqual(nodeArgs.slice(4), plan.testTargets);
});

test("parseCliArgs supports --concurrency passthrough and rejects invalid flags", () => {
  assert.deepEqual(parseCliArgs([]), { help: false, concurrency: undefined, passthrough: [] });
  assert.deepEqual(parseCliArgs(["--concurrency=4"]), { help: false, concurrency: 4, passthrough: [] });
  assert.deepEqual(parseCliArgs(["--concurrency", "2"]), { help: false, concurrency: 2, passthrough: [] });
  assert.deepEqual(parseCliArgs(["--test-concurrency=3", "--test-reporter=tap", "--test-only"]), {
    help: false,
    concurrency: 3,
    passthrough: ["--test-reporter=tap", "--test-only"],
  });
  assert.deepEqual(parseCliArgs(["--help"]), { help: true, concurrency: undefined, passthrough: [] });

  for (const bad of [
    ["--concurrency=0"],
    ["--concurrency=-1"],
    ["--concurrency=abc"],
    ["--concurrency"],
    ["--bogus"],
  ]) {
    assert.throws(() => parseCliArgs(bad));
  }
});

test("parseTestScripts deduplicates repeated validators/targets and keeps non-standard commands", () => {
  const plan = parseTestScripts({
    dev: "next dev",
    "test:a": "node scripts/check.mjs && node --test a.test.mjs",
    "test:b": "node scripts/check.mjs && node --import=./scripts/alias.mjs --test a.test.mjs b.test.mjs",
    "test:custom": "node --experimental-strip-types --test c.test.mjs",
  });
  assert.deepEqual(plan.scripts, ["test:a", "test:b", "test:custom"]);
  assert.deepEqual(plan.imports, ["./scripts/alias.mjs"]);
  assert.deepEqual(plan.validators, [{ script: "test:a", args: ["scripts/check.mjs"] }]);
  assert.deepEqual(plan.testTargets, ["a.test.mjs", "b.test.mjs"]);
  assert.deepEqual(plan.extraCommands, [
    { script: "test:custom", command: "node --experimental-strip-types --test c.test.mjs" },
  ]);
});

test("runTests exits zero on passing suites and non-zero when a validator or test fails", () => {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "artex-run-tests-"));
  const cleanEnv = { ...process.env };
  delete cleanEnv.NODE_TEST_CONTEXT;
  const runOpts = { webDir: tmpDir, env: cleanEnv, stdio: "pipe" };
  try {
    writeFileSync(path.join(tmpDir, "check-ok.mjs"), "process.exit(0);\n", "utf8");
    writeFileSync(path.join(tmpDir, "check-fail.mjs"), "process.exit(3);\n", "utf8");
    writeFileSync(
      path.join(tmpDir, "ok.test.mjs"),
      'import { test } from "node:test"; test("ok", () => {});\n',
      "utf8",
    );
    writeFileSync(
      path.join(tmpDir, "fail.test.mjs"),
      'import assert from "node:assert/strict"; import { test } from "node:test"; test("fail", () => { assert.fail("boom"); });\n',
      "utf8",
    );

    writeFileSync(
      path.join(tmpDir, "package.json"),
      JSON.stringify({
        scripts: { "test:ok": "node check-ok.mjs && node --test ok.test.mjs" },
      }),
      "utf8",
    );
    assert.equal(runTests(["--concurrency=1", "--test-reporter=dot"], runOpts), 0);

    writeFileSync(
      path.join(tmpDir, "package.json"),
      JSON.stringify({
        scripts: { "test:bad-validator": "node check-fail.mjs && node --test ok.test.mjs" },
      }),
      "utf8",
    );
    assert.equal(runTests([], runOpts), 3);

    writeFileSync(
      path.join(tmpDir, "package.json"),
      JSON.stringify({
        scripts: { "test:bad-suite": "node --test fail.test.mjs" },
      }),
      "utf8",
    );
    assert.notEqual(runTests(["--test-reporter=dot"], runOpts), 0);

    const badCli = spawnSync(process.execPath, [RUN_TESTS_PATH, "--concurrency=0"], {
      cwd: WEB_DIR,
      env: cleanEnv,
      encoding: "utf8",
    });
    assert.equal(badCli.status, 2);
    assert.match(badCli.stderr, /Invalid concurrency value/);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
