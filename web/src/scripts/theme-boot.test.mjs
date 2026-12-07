// Runs the real pre-hydration boot script from ThemeBootScript() in a VM with a
// fake document, cookie jar and localStorage, and checks how it resolves and
// migrates the stored theme preset.
//
// Run: node --import ./scripts/register-alias.mjs --test src/scripts/theme-boot.test.mjs

import { PREFERENCE_DEFAULTS } from "@/lib/preferences/preferences-config";
import { THEME_PRESET_VALUES } from "@/lib/preferences/theme";
import { ThemeBootScript } from "@/scripts/theme-boot";

import assert from "node:assert/strict";
import { test } from "node:test";
import vm from "node:vm";

const code = ThemeBootScript().props.dangerouslySetInnerHTML.__html;

function run({ cookies = {}, prefersDark = false } = {}) {
  const jar = new Map(Object.entries(cookies));
  const writes = [];
  const attributes = new Map();
  const classes = new Set();
  const warnings = [];

  const document = {
    get cookie() {
      return [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
    },
    set cookie(raw) {
      writes.push(raw);
      const [pair] = raw.split(";");
      const eq = pair.indexOf("=");
      jar.set(pair.slice(0, eq), pair.slice(eq + 1));
    },
    documentElement: {
      style: {},
      setAttribute: (k, v) => attributes.set(k, String(v)),
      classList: { toggle: (name, on) => (on ? classes.add(name) : classes.delete(name)) },
    },
  };
  const storage = new Map();
  const window = {
    localStorage: {
      getItem: (k) => (storage.has(k) ? storage.get(k) : null),
      setItem: (k, v) => storage.set(k, String(v)),
    },
    matchMedia: () => ({ matches: prefersDark }),
  };

  vm.runInNewContext(code, {
    document,
    window,
    console: { warn: (...args) => warnings.push(args) },
    Date,
  });
  assert.deepEqual(warnings, [], "boot script threw");
  return { attributes, classes, jar, writes };
}

test("defaults include ink and the default preset is ink", () => {
  assert.ok(THEME_PRESET_VALUES.includes("ink"));
  assert.ok(!THEME_PRESET_VALUES.includes("default"));
  assert.equal(PREFERENCE_DEFAULTS.theme_preset, "ink");
});

test("a stored 'default' preset is rewritten to 'ink' and persisted", () => {
  const { attributes, jar, writes } = run({ cookies: { theme_preset: "default" } });
  assert.equal(attributes.get("data-theme-preset"), "ink");
  assert.equal(jar.get("theme_preset"), "ink");
  assert.equal(writes.length, 1);
  assert.match(writes[0], /^theme_preset=ink; expires=.+; path=\/$/);
});

test("a valid stored preset is kept and nothing is written", () => {
  const other = THEME_PRESET_VALUES.find((v) => v !== "ink");
  const { attributes, writes } = run({ cookies: { theme_preset: other } });
  assert.equal(attributes.get("data-theme-preset"), other);
  assert.deepEqual(writes, []);
});

test("an unknown stored preset falls back to the default without a write", () => {
  const { attributes, writes } = run({ cookies: { theme_preset: "no-such-preset" } });
  assert.equal(attributes.get("data-theme-preset"), PREFERENCE_DEFAULTS.theme_preset);
  assert.deepEqual(writes, []);
});

test("no stored preference uses the defaults", () => {
  const { attributes, classes, writes } = run();
  assert.equal(attributes.get("data-theme-preset"), "ink");
  assert.equal(attributes.get("data-theme-mode"), PREFERENCE_DEFAULTS.theme_mode);
  assert.equal(classes.has("dark"), PREFERENCE_DEFAULTS.theme_mode === "dark");
  assert.deepEqual(writes, []);
});

test("a stored mode is kept when the preset is migrated", () => {
  const { attributes, classes } = run({ cookies: { theme_mode: "light", theme_preset: "default" } });
  assert.equal(attributes.get("data-theme-mode"), "light");
  assert.equal(classes.has("dark"), false);
  assert.equal(attributes.get("data-theme-preset"), "ink");
});
