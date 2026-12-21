import { readThemeColors, readThemePreset } from "../src/scripts/theme-colors.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("a dark rule before the light rule keeps each preset color in its own mode", () => {
  const css = `
    .dark:root[data-theme-preset="ocean"] { --primary: #111; }
    :root[data-theme-preset="ocean"] { --primary: #fff; }
  `;
  assert.deepEqual(readThemeColors(css, "ocean"), { light: "#fff", dark: "#111" });
});

test("preset colors accept single quotes and unquoted identifiers with optional whitespace", () => {
  const css = `
    :root[data-theme-preset='soft-pop'] { --primary: #abc; }
    .dark:root[ data-theme-preset = soft-pop ] { --primary: #def; }
    :root[data-theme-preset=soft-pop-extra] { --primary: red; }
    .preview :root[data-theme-preset='soft-pop'] { --primary: orange; }
  `;
  assert.deepEqual(readThemeColors(css, "soft-pop"), { light: "#abc", dark: "#def" });
});

test("quoted preset values can contain punctuation and unquoted identifiers can contain non-ASCII letters", () => {
  const css = `
    :root[data-theme-preset='soft.pop'] { --primary: #abc; }
    .dark:root[data-theme-preset = "soft.pop"] { --primary: #def; }
    :root[data-theme-preset='海洋'] { --primary: #123; }
    .dark:root[data-theme-preset=海洋] { --primary: #456; }
  `;
  assert.deepEqual(readThemeColors(css, "soft.pop"), { light: "#abc", dark: "#def" });
  assert.deepEqual(readThemeColors(css, "海洋"), { light: "#123", dark: "#456" });
});

test("a nonbreaking space belongs to the preset identifier", () => {
  const css = ":root[data-theme-preset=\u00a0soft-pop] { --primary: #abc; }";
  assert.deepEqual(readThemeColors(css, "soft-pop"), { light: "", dark: "" });
  assert.deepEqual(readThemeColors(css, "\u00a0soft-pop"), { light: "#abc", dark: "" });
});

test("escaped quotes and hexadecimal escapes match the decoded preset value", () => {
  const css = String.raw`
    /* label: Soft Pop */
    /* value: soft'pop */
    :root[data-theme-preset='soft\'pop'] { --primary: #abc; }
    .dark:root[data-theme-preset="soft\27 pop"] { --primary: #def; }
  `;
  assert.deepEqual(readThemePreset(css, "different.css").primary, { light: "#abc", dark: "#def" });
  assert.deepEqual(readThemeColors(css, "soft\\'pop"), { light: "", dark: "" });
});

test("preset metadata keeps nonbreaking spaces at both ends of a name", () => {
  const css = `
    /* label: Soft Pop */
    /* value: \u00a0soft-pop\u00a0 */
    :root[data-theme-preset='\u00a0soft-pop\u00a0'] { --primary: #abc; }
    .dark:root[data-theme-preset=soft-pop] { --primary: red; }
  `;
  const preset = readThemePreset(css, "different.css");
  assert.equal(preset.value, "\u00a0soft-pop\u00a0");
  assert.deepEqual(preset.primary, { light: "#abc", dark: "" });
});

test("invalid selectors cannot override a preset or stop its remaining colors from loading", () => {
  const css = String.raw`
    :root[data-theme-preset=soft\.pop] { --primary: #abc; }
    :root[data-theme-preset=soft.pop] { --primary: red; }
    :root[data-theme-preset="other"]! { --primary: orange; }
    .dark:root[data-theme-preset="soft.pop"] { --primary: #def; }
  `;
  assert.deepEqual(readThemeColors(css, "soft.pop"), { light: "#abc", dark: "#def" });
});

test("CSS string continuations and ASCII case flags work without folding non-ASCII letters", () => {
  const css = `
    :root[data-theme-preset='SOFT\\\r\n-É' i] { --primary: #abc; }
    .dark:root[data-theme-preset="soft\\\n-É"] { --primary: #def; }
    :root[data-theme-preset="soft-é" i] { --primary: red; }
    .dark:root[data-theme-preset="SOFT-É"] { --primary: orange; }
  `;
  assert.deepEqual(readThemeColors(css, "soft-É"), { light: "#abc", dark: "#def" });
});

test("root preset selectors allow reordered parts and HTML attribute names in either case", () => {
  const css = `
    [DATA-THEME-PRESET=neon]:root { --primary: #abc; }
    :root[data-theme-preset=neon].dark { --primary: #def; }
    .dark :root[data-theme-preset=neon] { --primary: red; }
    :root[data-theme-preset=neon].other { --primary: orange; }
    :root[data-theme-preset=NEON] { --primary: green; }
  `;
  assert.deepEqual(readThemeColors(css, "neon"), { light: "#abc", dark: "#def" });
});

test("a missing light color stays empty even with a comment and a later dark color", () => {
  const css = `
    :root[data-theme-preset="ocean"] { /* --primary: red; */ --primary-foreground: black; }
    .dark:root[data-theme-preset="ocean"] { --primary: #111; }
  `;
  assert.deepEqual(readThemeColors(css, "ocean"), { light: "", dark: "#111" });
});

test("a missing dark color cannot come from another rule or preset", () => {
  const css = `
    :root[data-theme-preset="ocean"] { --primary: #fff; }
    .dark:root[data-theme-preset="ocean"] { --background: black; }
    .swatch { --primary: red; }
    .dark:root[data-theme-preset="forest"] { --primary: green; }
  `;
  assert.deepEqual(readThemeColors(css, "ocean"), { light: "#fff", dark: "" });
});

test("print rules cannot override a top-level color or supply a missing one", () => {
  const css = `
    :root { --primary: #fff; }
    .dark:root[data-theme-preset="ocean"] { --primary: #111; }
    @media print {
      :root { --primary: black; }
      .dark { --primary: white; }
      :root[data-theme-preset="ocean"] { --primary: red; }
      .dark:root[data-theme-preset="ocean"] { --primary: green; }
    }
  `;
  assert.deepEqual(readThemeColors(css), { light: "#fff", dark: "" });
  assert.deepEqual(readThemeColors(css, "ocean"), { light: "", dark: "#111" });
});

test("the default colors come from the global :root and .dark rules", () => {
  const css = `
    :root { --primary: oklch(0.205 0 0); }
    .dark { --primary: oklch(0.922 0 0); }
    .dark:root[data-theme-preset="ocean"] { --primary: #111; }
  `;
  assert.deepEqual(readThemeColors(css), { light: "oklch(0.205 0 0)", dark: "oklch(0.922 0 0)" });
});

test("blank metadata fields fall back to the filename without consuming the next line", () => {
  const css = `
    /*
    label:
    value:
    */
    :root[data-theme-preset="ocean"] { --primary: #fff; }
    .dark:root[data-theme-preset="ocean"] { --primary: #111; }
  `;
  assert.deepEqual(readThemePreset(css, "ocean.css"), {
    label: "ocean",
    value: "ocean",
    primary: { light: "#fff", dark: "#111" },
  });
});

test("declarations and comments inside rules cannot supply preset metadata", () => {
  const css = `
    :root[data-theme-preset="forest"] {
      --chart-label: #123;
      --chart-value: #456;
      /* value: unrelated */
      --primary: #aca;
    }
    .dark:root[data-theme-preset="forest"] { --primary: #393; }
  `;
  assert.deepEqual(readThemePreset(css, "forest.css"), {
    label: "forest",
    value: "forest",
    primary: { light: "#aca", dark: "#393" },
  });
});

test("explicit comment metadata selects the preset independently of the filename", () => {
  const css = `
    /* label: Soft Pop */
    /* value: soft-pop */
    :root[data-theme-preset="soft-pop"] { --primary: #abc; }
    .dark:root[data-theme-preset="soft-pop"] { --primary: #def; }
  `;
  assert.deepEqual(readThemePreset(css, "different.css"), {
    label: "Soft Pop",
    value: "soft-pop",
    primary: { light: "#abc", dark: "#def" },
  });
});
