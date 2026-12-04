import {
  canHighlight,
  HIGHLIGHT_MAX_CHARS,
  HIGHLIGHT_MAX_LINES,
  workspaceImageType,
  workspacePreviewKind,
} from "./file-preview.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("workspacePreviewKind picks the view from the extension, case-insensitively", () => {
  assert.equal(workspacePreviewKind("tasks/3/shot.PNG"), "image");
  assert.equal(workspacePreviewKind("tasks/3/photo.jpeg"), "image");
  assert.equal(workspacePreviewKind("report.md"), "markdown");
  assert.equal(workspacePreviewKind("scan/ffuf.json"), "json");
  assert.equal(workspacePreviewKind("transcripts/run.jsonl"), "json");
  assert.equal(workspacePreviewKind("nmap/out.xml"), "markup");
  assert.equal(workspacePreviewKind("response.html"), "markup");
  assert.equal(workspacePreviewKind("exploit.py"), "text");
  assert.equal(workspacePreviewKind("worker.log"), "text");
});

test("workspacePreviewKind reads only the last path segment", () => {
  assert.equal(workspacePreviewKind("notes.md/README"), "text");
  assert.equal(workspacePreviewKind(".png"), "text");
  assert.equal(workspacePreviewKind("archive.tar.gz"), "text");
});

test("SVG is shown as markup source, never as an image", () => {
  assert.equal(workspacePreviewKind("logo.svg"), "markup");
  assert.equal(workspaceImageType("logo.svg"), null);
});

test("workspaceImageType returns a fixed MIME type and ignores inherited keys", () => {
  assert.equal(workspaceImageType("a/b.jpg"), "image/jpeg");
  assert.equal(workspaceImageType("a/b.webp"), "image/webp");
  assert.equal(workspaceImageType("a/b.txt"), null);
  assert.equal(workspaceImageType("a/b.constructor"), null);
  assert.equal(workspaceImageType("a/b.__proto__"), null);
});

test("canHighlight stops at the character and line limits", () => {
  assert.equal(canHighlight(""), true);
  assert.equal(canHighlight("x".repeat(HIGHLIGHT_MAX_CHARS)), true);
  assert.equal(canHighlight("x".repeat(HIGHLIGHT_MAX_CHARS + 1)), false);
  assert.equal(canHighlight("\n".repeat(HIGHLIGHT_MAX_LINES - 1)), true);
  assert.equal(canHighlight("\n".repeat(HIGHLIGHT_MAX_LINES)), false);
});
