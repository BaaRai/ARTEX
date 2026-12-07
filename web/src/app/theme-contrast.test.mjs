// WCAG 2.1 AA contrast checks for the base Ink theme in globals.css.
//
// Text pairs need 4.5:1 (SC 1.4.3); borders, inputs, focus rings, chart marks
// and the switch track need 3:1 against what they sit on (SC 1.4.11).
// Translucent surfaces such as `bg-destructive/20` are composited over the
// surface underneath before the ratio is taken, the same way the browser
// paints them.
//
// Run: node --test src/app/theme-contrast.test.mjs

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const css = readFileSync(new URL("./globals.css", import.meta.url), "utf8");
const switchSource = readFileSync(new URL("../components/ui/switch.tsx", import.meta.url), "utf8");

function block(selector) {
  const start = css.search(new RegExp(`^${selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*\\{`, "m"));
  assert.notEqual(start, -1, `${selector} block not found in globals.css`);
  const body = css.slice(css.indexOf("{", start) + 1, css.indexOf("}", start));
  const vars = {};
  for (const [, name, value] of body.matchAll(/--([\w-]+):\s*([^;]+);/g)) vars[name] = value.trim();
  return vars;
}

const light = block(":root");
const dark = { ...light, ...block(".dark") };

function parseHex(value) {
  const m = /^#([0-9a-f]{6})$/i.exec(value);
  assert.ok(m, `expected a #rrggbb colour, got ${value}`);
  return [0, 2, 4].map((i) => Number.parseInt(m[1].slice(i, i + 2), 16));
}

function color(vars, name) {
  assert.ok(vars[name], `--${name} is not defined`);
  return parseHex(vars[name]);
}

// Source-over compositing of `fg` at `alpha` on an opaque `bg`.
function composite(fg, alpha, bg) {
  return fg.map((c, i) => c * alpha + bg[i] * (1 - alpha));
}

function luminance(rgb) {
  const [r, g, b] = rgb.map((c) => {
    const s = c / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

export function contrast(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

const TEXT = 4.5;
const UI = 3;

// Destructive tints that carry `text-destructive`, per mode (button
// destructive variant, dropdown/context/menubar destructive items, bubble,
// main-content banner, login error list): light uses /5, /10 and hover /20;
// dark uses /20 and hover /30 on top of the shared /5 and /10.
const DESTRUCTIVE_TINTS = { light: [0.05, 0.1, 0.2], dark: [0.05, 0.1, 0.2, 0.3] };

// Unchecked switch track: `data-unchecked:bg-input`, optionally overridden in
// dark mode with `dark:data-unchecked:bg-input/NN`.
function switchTrackAlpha(mode) {
  const darkOverride = /dark:data-unchecked:bg-input(?:\/(\d+))?/.exec(switchSource);
  if (mode === "dark" && darkOverride) return darkOverride[1] ? Number(darkOverride[1]) / 100 : 1;
  const base = /(?<!:)data-unchecked:bg-input(?:\/(\d+))?/.exec(switchSource);
  assert.ok(base, "switch.tsx no longer sets data-unchecked:bg-input; update this test");
  return base[1] ? Number(base[1]) / 100 : 1;
}

function checks(mode, vars) {
  const c = (name) => color(vars, name);
  const out = [];
  const pair = (label, fg, bg, min) => out.push({ label, fg, bg, min });

  for (const [fg, bg] of [
    ["foreground", "background"],
    ["card-foreground", "card"],
    ["popover-foreground", "popover"],
    ["primary-foreground", "primary"],
    ["secondary-foreground", "secondary"],
    ["muted-foreground", "background"],
    ["muted-foreground", "muted"],
    ["muted-foreground", "popover"],
    ["accent-foreground", "accent"],
    ["sidebar-foreground", "sidebar"],
    ["sidebar-primary-foreground", "sidebar-primary"],
    ["sidebar-accent-foreground", "sidebar-accent"],
    ["destructive", "background"],
    ["destructive", "popover"],
    ["destructive-foreground", "destructive"],
  ]) {
    pair(`--${fg} on --${bg}`, c(fg), c(bg), TEXT);
  }

  // Solid destructive buttons darken/lighten to /90 on hover.
  pair(
    "--destructive-foreground on --destructive/90 over --background",
    c("destructive-foreground"),
    composite(c("destructive"), 0.9, c("background")),
    TEXT,
  );

  for (const surface of ["background", "popover"]) {
    for (const alpha of DESTRUCTIVE_TINTS[mode]) {
      pair(
        `--destructive on --destructive/${Math.round(alpha * 100)} over --${surface}`,
        c("destructive"),
        composite(c("destructive"), alpha, c(surface)),
        TEXT,
      );
    }
  }

  for (const [fg, bg] of [
    ["border", "background"],
    ["input", "background"],
    ["ring", "background"],
    ["sidebar-border", "sidebar"],
    ["sidebar-ring", "sidebar"],
    ["chart-1", "card"],
    ["chart-2", "card"],
    ["chart-3", "card"],
    ["chart-4", "card"],
    ["chart-5", "card"],
  ]) {
    pair(`--${fg} on --${bg}`, c(fg), c(bg), UI);
  }

  const trackAlpha = switchTrackAlpha(mode);
  pair(
    `unchecked switch track (--input/${Math.round(trackAlpha * 100)}) on --background`,
    composite(c("input"), trackAlpha, c("background")),
    c("background"),
    UI,
  );

  return out;
}

for (const [mode, vars] of [
  ["light", light],
  ["dark", dark],
]) {
  test(`Ink ${mode} palette meets WCAG 2.1 AA`, () => {
    const failures = checks(mode, vars)
      .map((p) => ({ ...p, ratio: contrast(p.fg, p.bg) }))
      .filter((p) => p.ratio < p.min)
      .map((p) => `${p.label}: ${p.ratio.toFixed(2)}:1 < ${p.min}:1`);
    assert.deepEqual(failures, []);
  });
}

test("contrast helper matches known WCAG values", () => {
  assert.equal(contrast([0, 0, 0], [255, 255, 255]).toFixed(2), "21.00");
  assert.equal(contrast(parseHex("#777777"), parseHex("#ffffff")).toFixed(2), "4.48");
  // Compositing: 50% black over white is #808080 (128 after rounding).
  const half = composite([0, 0, 0], 0.5, [255, 255, 255]);
  assert.ok(Math.abs(half[0] - 127.5) < 1e-9);
});

test("reviewer's failing values from #1022 are caught", () => {
  // Regression guard for the compositing logic: these were reported failing.
  const ratio = contrast(parseHex("#eb5757"), composite(parseHex("#eb5757"), 0.3, parseHex("#121212")));
  assert.ok(ratio < TEXT, `expected #eb5757 on /30 over #121212 to fail, got ${ratio.toFixed(2)}`);
  const track = contrast(composite(parseHex("#6b6b6b"), 0.8, parseHex("#121212")), parseHex("#121212"));
  assert.equal(track.toFixed(2), "2.68");
});
