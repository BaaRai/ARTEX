import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import test from "node:test";

const { ReadErrorNotice } = await import("@/components/read-error-notice");

const noop = () => undefined;

// A cancellation is not a failure. Two subscribers on one query key cancel
// each other's in-flight read, and the CancelledError that lands afterwards
// carries no message — rendering it left a permanent empty "Load failed: "
// banner whose Retry reproduced it forever.
test("ReadErrorNotice renders nothing for a cancellation", () => {
  assert.equal(renderToStaticMarkup(createElement(ReadErrorNotice, { error: null, onRetry: noop })), "");
  assert.equal(renderToStaticMarkup(createElement(ReadErrorNotice, { error: new Error(""), onRetry: noop })), "");
});

test("ReadErrorNotice renders an alert carrying the message and a Retry", () => {
  const html = renderToStaticMarkup(createElement(ReadErrorNotice, { error: new Error("boom"), onRetry: noop }));
  assert.match(html, /role="alert"/);
  assert.match(html, /Load failed: boom/);
  assert.match(html, /<button/);
  assert.match(html, /Retry/);
});

// The bug was an empty string after the prefix, so pin that the prefix alone
// is never emitted: a non-empty message must be what follows it.
test("ReadErrorNotice never emits the bare prefix", () => {
  const html = renderToStaticMarkup(
    createElement(ReadErrorNotice, { error: new Error("Failed to fetch"), onRetry: noop }),
  );
  assert.ok(!/Load failed:\s*</.test(html), `bare prefix in: ${html}`);
  assert.match(html, /Load failed: Failed to fetch/);
});
