import { createNextConfig, parseBuildCpus, parseBuildId } from "../next.config.mjs";
import {
  buildNodeTestArgs,
  hasUnsupportedShellSyntax,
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
const GLOBSTAR_DIR_PLACEHOLDER = "__GLOBSTAR_DIR__";

function globToRegExp(pattern) {
  return new RegExp(
    `^${pattern
      .replace(/[.+?^${}()|[\]\\]/g, "\\$&")
      .replace(/\*\*\//g, GLOBSTAR_DIR_PLACEHOLDER)
      .replace(/\*/g, "[^/]*")
      .replaceAll(GLOBSTAR_DIR_PLACEHOLDER, "(?:.*/)?")}$`,
  );
}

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

test("createNextConfig sets generateBuildId only when NEXT_BUILD_ID is valid", () => {
  assert.equal(parseBuildId(" v0.7.3 "), "v0.7.3");
  assert.equal(Object.hasOwn(createNextConfig({}), "generateBuildId"), false);

  const valid = createNextConfig({ NEXT_EXPORT: "1", NEXT_BUILD_ID: "435500e89969" });
  assert.equal(valid.generateBuildId(), "435500e89969");
  assert.equal(valid.output, "export");

  for (const bad of ["", "   ", ".", "..", "a/b", "a b", "a?b", "x".repeat(129)]) {
    const cfg = createNextConfig({ NEXT_BUILD_ID: bad });
    assert.equal(Object.hasOwn(cfg, "generateBuildId"), false, `expected invalid NEXT_BUILD_ID=${bad} to be ignored`);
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
    const regex = globToRegExp(target);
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

test("parseCliArgs supports --concurrency, --keep-going, passthrough, and rejects invalid flags", () => {
  assert.deepEqual(parseCliArgs([]), { help: false, keepGoing: false, concurrency: undefined, passthrough: [] });
  assert.deepEqual(parseCliArgs(["--keep-going"]), {
    help: false,
    keepGoing: true,
    concurrency: undefined,
    passthrough: [],
  });
  assert.deepEqual(parseCliArgs(["--concurrency=4"]), {
    help: false,
    keepGoing: false,
    concurrency: 4,
    passthrough: [],
  });
  assert.deepEqual(parseCliArgs(["--concurrency", "2"]), {
    help: false,
    keepGoing: false,
    concurrency: 2,
    passthrough: [],
  });
  assert.deepEqual(parseCliArgs(["--keep-going", "--test-concurrency=3", "--test-reporter=tap", "--test-only"]), {
    help: false,
    keepGoing: true,
    concurrency: 3,
    passthrough: ["--test-reporter=tap", "--test-only"],
  });
  assert.deepEqual(parseCliArgs(["--help"]), {
    help: true,
    keepGoing: false,
    concurrency: undefined,
    passthrough: [],
  });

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

test("globToRegExp preserves globstar depth for nested and direct paths", () => {
  const regex = globToRegExp("src/**/_state/*.test.mjs");
  assert.equal(regex.test("src/x/y/_state/a.test.mjs"), true);
  assert.equal(regex.test("src/_state/a.test.mjs"), true);
  assert.equal(regex.test("src/x/y/_state/nested/a.test.mjs"), false);
  assert.equal(regex.test("src/x/other/a.test.mjs"), false);
});

test("tokenizeCommand, splitChainedCommands, and parseTestScripts reject unterminated quotes", () => {
  for (const bad of ['node --test "a.test.mjs', "node --test 'a.test.mjs", 'node --test "a.test.mjs\\"']) {
    assert.throws(() => tokenizeCommand(bad), /Unterminated quote in test command/);
    assert.throws(() => splitChainedCommands(bad), /Unterminated quote in test command/);
    assert.throws(() => parseTestScripts({ "test:bad": bad }), /Unterminated quote in test command/);
  }
});

test("parseTestScripts routes unsupported shell syntax intact to extraCommands", () => {
  const unsupportedScripts = {
    "test:pipe": "node --test ok.test.mjs | false",
    "test:or": "node --test ok.test.mjs || node fallback.mjs",
    "test:semi": "node --test ok.test.mjs; node after.mjs",
    "test:redir-out": "node --test ok.test.mjs > result.txt",
    "test:redir-in": "node --test ok.test.mjs < input.txt",
    "test:backtick": "node --test `echo ok.test.mjs`",
    "test:cmdsub": "node --test $(echo ok.test.mjs)",
    "test:quoted-cmdsub": 'node --test "$(echo ok.test.mjs)"',
    "test:background": "node --test ok.test.mjs &",
    "test:subshell": "(node --test ok.test.mjs)",
  };

  for (const command of Object.values(unsupportedScripts)) {
    assert.equal(hasUnsupportedShellSyntax(command), true, `expected unsupported shell syntax: ${command}`);
  }

  const plan = parseTestScripts(unsupportedScripts);
  assert.deepEqual(plan.testTargets, []);
  assert.deepEqual(plan.validators, []);
  assert.deepEqual(plan.suites, []);
  assert.deepEqual(
    plan.extraCommands,
    Object.entries(unsupportedScripts).map(([script, command]) => ({ script, command })),
  );

  for (const supported of [
    'node --test "src/app/(main)/system/notify/_components/*.test.mjs"',
    'node scripts/check-i18n.mjs && node --test "a && b.test.mjs"',
    'node --test "a | b.test.mjs"',
    "node --test 'a > b; $(c) `d`.test.mjs'",
  ]) {
    assert.equal(hasUnsupportedShellSyntax(supported), false, `expected supported syntax: ${supported}`);
  }
});

test("parseTestScripts routes chains with post-test commands intact to extraCommands", () => {
  const plan = parseTestScripts({
    "test:post": "node --test mark.test.mjs && node clean.mjs",
    "test:pre-and-post": "node setup.mjs && node --test mark.test.mjs && node clean.mjs",
    "test:pre-only": "node setup.mjs && node --test ok.test.mjs",
  });

  assert.deepEqual(plan.validators, [{ script: "test:pre-only", args: ["setup.mjs"] }]);
  assert.deepEqual(plan.testTargets, ["ok.test.mjs"]);
  assert.deepEqual(plan.extraCommands, [
    { script: "test:post", command: "node --test mark.test.mjs && node clean.mjs" },
    { script: "test:pre-and-post", command: "node setup.mjs && node --test mark.test.mjs && node clean.mjs" },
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

    writeFileSync(
      path.join(tmpDir, "package.json"),
      JSON.stringify({
        scripts: { "test:pipe-false": "node --test ok.test.mjs | false" },
      }),
      "utf8",
    );
    const pipeFalseExit = runTests([], runOpts);
    if (process.platform === "win32") {
      assert.notEqual(pipeFalseExit, 0);
    } else {
      assert.equal(pipeFalseExit, 1);
    }

    writeFileSync(path.join(tmpDir, "fail-pipe.mjs"), "process.exit(1);\n", "utf8");
    writeFileSync(
      path.join(tmpDir, "package.json"),
      JSON.stringify({
        scripts: { "test:pipe-node": "node --test ok.test.mjs | node fail-pipe.mjs" },
      }),
      "utf8",
    );
    assert.equal(runTests([], runOpts), 1);

    writeFileSync(
      path.join(tmpDir, "package.json"),
      JSON.stringify({
        scripts: { "test:redirect": "node --test ok.test.mjs > result.txt" },
      }),
      "utf8",
    );
    assert.equal(runTests([], runOpts), 0);
    assert.equal(existsSync(path.join(tmpDir, "result.txt")), true);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("runTests preserves execution order for post-test commands in && chains", () => {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "artex-run-tests-post-"));
  const cleanEnv = { ...process.env };
  delete cleanEnv.NODE_TEST_CONTEXT;
  const runOpts = { webDir: tmpDir, env: cleanEnv, stdio: "pipe" };
  try {
    writeFileSync(
      path.join(tmpDir, "mark.test.mjs"),
      [
        'import { writeFileSync } from "node:fs";',
        'import { test } from "node:test";',
        'test("mark", () => { writeFileSync("marker.txt", "created", "utf8"); });',
        "",
      ].join("\n"),
      "utf8",
    );
    writeFileSync(
      path.join(tmpDir, "clean.mjs"),
      [
        'import assert from "node:assert/strict";',
        'import { existsSync, unlinkSync } from "node:fs";',
        'assert.equal(existsSync("marker.txt"), true, "marker.txt must exist before clean.mjs runs");',
        'unlinkSync("marker.txt");',
        "",
      ].join("\n"),
      "utf8",
    );
    writeFileSync(
      path.join(tmpDir, "package.json"),
      JSON.stringify({
        scripts: { "test:ordered": "node --test mark.test.mjs && node clean.mjs" },
      }),
      "utf8",
    );

    assert.equal(runTests([], runOpts), 0);
    assert.equal(existsSync(path.join(tmpDir, "marker.txt")), false);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("runTests fails fast by default and runs remaining steps with --keep-going", () => {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "artex-run-tests-keep-going-"));
  const cleanEnv = { ...process.env };
  delete cleanEnv.NODE_TEST_CONTEXT;
  const runOpts = { webDir: tmpDir, env: cleanEnv, stdio: "pipe" };
  const markerPath = (name) => path.join(tmpDir, name);
  const clearMarkers = (...names) => {
    for (const name of names) {
      rmSync(markerPath(name), { force: true });
    }
  };
  try {
    writeFileSync(path.join(tmpDir, "validator-fail.mjs"), "process.exit(3);\n", "utf8");
    writeFileSync(
      path.join(tmpDir, "validator-second.mjs"),
      'import { writeFileSync } from "node:fs"; writeFileSync("validator2.marker", "ran", "utf8"); process.exit(4);\n',
      "utf8",
    );
    writeFileSync(
      path.join(tmpDir, "extra-fail.mjs"),
      'import { writeFileSync } from "node:fs"; writeFileSync("extra1.marker", "ran", "utf8"); process.exit(5);\n',
      "utf8",
    );
    writeFileSync(
      path.join(tmpDir, "extra-after.mjs"),
      'import { writeFileSync } from "node:fs"; writeFileSync("extra2.marker", "ran", "utf8");\n',
      "utf8",
    );
    writeFileSync(
      path.join(tmpDir, "ok.test.mjs"),
      'import { test } from "node:test"; test("ok", () => {});\n',
      "utf8",
    );
    writeFileSync(
      path.join(tmpDir, "mark.test.mjs"),
      [
        'import { writeFileSync } from "node:fs";',
        'import { test } from "node:test";',
        'test("mark", () => { writeFileSync("suite.marker", "ran", "utf8"); });',
        "",
      ].join("\n"),
      "utf8",
    );

    writeFileSync(
      path.join(tmpDir, "package.json"),
      JSON.stringify({
        scripts: {
          "test:v1": "node validator-fail.mjs && node --test mark.test.mjs",
          "test:v2": "node validator-second.mjs && node --test mark.test.mjs",
          "test:extra1": "node --test ok.test.mjs && node extra-fail.mjs",
          "test:extra2": "node --test ok.test.mjs && node extra-after.mjs",
        },
      }),
      "utf8",
    );

    // Without --keep-going: failing validator exits non-zero and skips remaining validators, extras, and suites.
    assert.equal(runTests(["--test-reporter=dot"], runOpts), 3);
    assert.equal(existsSync(markerPath("validator2.marker")), false);
    assert.equal(existsSync(markerPath("extra1.marker")), false);
    assert.equal(existsSync(markerPath("extra2.marker")), false);
    assert.equal(existsSync(markerPath("suite.marker")), false);

    // With --keep-going: failing validator still runs remaining validators, extraCommands, and test suites,
    // and returns the first non-zero exit code.
    assert.equal(runTests(["--keep-going", "--test-reporter=dot"], runOpts), 3);
    assert.equal(existsSync(markerPath("validator2.marker")), true);
    assert.equal(existsSync(markerPath("extra1.marker")), true);
    assert.equal(existsSync(markerPath("extra2.marker")), true);
    assert.equal(existsSync(markerPath("suite.marker")), true);

    // Failing extraCommand without vs. with --keep-going.
    clearMarkers("extra1.marker", "extra2.marker", "suite.marker");
    writeFileSync(
      path.join(tmpDir, "package.json"),
      JSON.stringify({
        scripts: {
          "test:extra1": "node --test ok.test.mjs && node extra-fail.mjs",
          "test:extra2": "node --test ok.test.mjs && node extra-after.mjs",
          "test:suite": "node --test mark.test.mjs",
        },
      }),
      "utf8",
    );

    assert.equal(runTests(["--test-reporter=dot"], runOpts), 5);
    assert.equal(existsSync(markerPath("extra1.marker")), true);
    assert.equal(existsSync(markerPath("extra2.marker")), false);
    assert.equal(existsSync(markerPath("suite.marker")), false);

    clearMarkers("extra1.marker", "extra2.marker", "suite.marker");
    assert.equal(runTests(["--keep-going", "--test-reporter=dot"], runOpts), 5);
    assert.equal(existsSync(markerPath("extra1.marker")), true);
    assert.equal(existsSync(markerPath("extra2.marker")), true);
    assert.equal(existsSync(markerPath("suite.marker")), true);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
