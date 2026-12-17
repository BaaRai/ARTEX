import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import { Progress } from "@/components/ui/progress";

import assert from "node:assert/strict";
import test from "node:test";

function renderProgress(props) {
  return renderToStaticMarkup(createElement(Progress, props));
}

test("zero and partial progress are determinate, and reaching the maximum completes the bar", () => {
  for (const value of [0, 42, 100]) {
    const html = renderProgress({ value });
    assert.ok(html.includes(`aria-valuenow="${value}"`));
    assert.ok(html.includes(`aria-valuetext="${value}%"`));
    assert.ok(html.includes(`data-state="${value === 100 ? "complete" : "loading"}"`));
  }
});

test("the indicator and accessible value use the same custom maximum", () => {
  const html = renderProgress({ value: 2, max: 8 });
  assert.match(html, /aria-valuemax="8"/);
  assert.match(html, /aria-valuenow="2"/);
  assert.match(html, /aria-valuetext="25%"/);
  assert.match(html, /translateX\(-75%\)/);
});

test("unknown progress stays indeterminate without announcing zero", () => {
  for (const value of [null, undefined]) {
    const html = renderProgress({ value });
    assert.match(html, /data-state="indeterminate"/);
    assert.doesNotMatch(html, /aria-valuenow|aria-valuetext/);
  }
});
