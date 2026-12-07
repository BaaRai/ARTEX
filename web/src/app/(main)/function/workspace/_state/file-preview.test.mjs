import {
  canHighlight,
  decodeTail,
  formatHexDump,
  HIGHLIGHT_MAX_CHARS,
  HIGHLIGHT_MAX_LINES,
  isWorkspaceJsonl,
  parseCsv,
  parseJsonl,
  sortWorkspaceEntries,
  workspaceAudioType,
  workspaceBinaryPreviewType,
  workspaceImageType,
  workspacePdfType,
  workspacePreviewKind,
  workspaceVideoType,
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

const utf8 = (s) => new TextEncoder().encode(s);

test("decodeTail drops the cut first line", () => {
  assert.equal(decodeTail(utf8("rt of a line\nline 2\nline 3\n")), "line 2\nline 3\n");
});

test("decodeTail keeps a single long line, minus a cut character", () => {
  const bytes = utf8("é tail");
  assert.equal(decodeTail(bytes.subarray(1)), " tail");
});

test("decodeTail treats NUL bytes and invalid UTF-8 as binary", () => {
  assert.equal(decodeTail(new Uint8Array([0x0a, 0x41, 0x00, 0x42])), null);
  assert.equal(decodeTail(new Uint8Array([0x0a, 0x41, 0xff, 0x42])), null);
});

test("decodeTail leaves out a character cut off at the end", () => {
  const bytes = utf8("x\nline é");
  assert.equal(decodeTail(bytes.subarray(0, bytes.length - 1)), "line ");
});

test("workspacePreviewKind recognizes PDF, CSV/TSV, video, and audio", () => {
  assert.equal(workspacePreviewKind("reports/summary.PDF"), "pdf");
  assert.equal(workspacePreviewKind("exports/findings.csv"), "csv");
  assert.equal(workspacePreviewKind("exports/hosts.tsv"), "csv");
  assert.equal(workspacePreviewKind("captures/demo.mp4"), "video");
  assert.equal(workspacePreviewKind("captures/clip.webm"), "video");
  assert.equal(workspacePreviewKind("audio/note.mp3"), "audio");
  assert.equal(workspacePreviewKind("audio/call.wav"), "audio");
  assert.equal(workspacePdfType("reports/summary.pdf"), "application/pdf");
  assert.equal(workspaceVideoType("captures/demo.mp4"), "video/mp4");
  assert.equal(workspaceAudioType("audio/note.mp3"), "audio/mpeg");
  assert.deepEqual(workspaceBinaryPreviewType("reports/summary.pdf"), { kind: "pdf", type: "application/pdf" });
  assert.equal(workspaceBinaryPreviewType("exports/findings.csv"), null);
});

test("parseCsv parses RFC-4180 quotes, escaped quotes, and auto-detects delimiters", () => {
  const comma = parseCsv('host,port,note\n"example.com",443,"hello, ""world"""\n10.0.0.1,80,plain\n');
  assert.equal(comma.delimiter, ",");
  assert.deepEqual(comma.headers, ["host", "port", "note"]);
  assert.deepEqual(comma.rows, [
    ["example.com", "443", 'hello, "world"'],
    ["10.0.0.1", "80", "plain"],
  ]);
  assert.equal(comma.truncated, false);
  assert.equal(comma.totalColumns, 3);

  const semi = parseCsv("a;b;c\n1;2;3");
  assert.equal(semi.delimiter, ";");
  assert.deepEqual(semi.rows, [["1", "2", "3"]]);

  const capped = parseCsv("h\n1\n2\n3\n4", { maxRows: 2 });
  assert.equal(capped.truncated, true);
  assert.equal(capped.rows.length, 2);
});

test("formatHexDump formats offset, hex bytes, and printable ASCII", () => {
  const bytes = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x00, 0xff]);
  const rows = formatHexDump(bytes, 16);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].offset, "00000000");
  assert.equal(rows[0].hex, "25 50 44 46 00 ff");
  assert.equal(rows[0].ascii, "%PDF..");
});

test("parseJsonl pretty-prints each line, extracts summaries, and handles invalid lines", () => {
  assert.equal(isWorkspaceJsonl("logs/events.jsonl"), true);
  assert.equal(isWorkspaceJsonl("logs/events.ndjson"), true);
  assert.equal(isWorkspaceJsonl("logs/events.json"), false);

  const parsed = parseJsonl('{"type":"http","status":200,"url":"https://example.com"}\nnot-json\n{"id":2}\n');
  assert.equal(parsed.totalLines, 3);
  assert.equal(parsed.truncated, false);
  assert.equal(parsed.records[0].valid, true);
  assert.equal(parsed.records[0].summary, "http · 200 · https://example.com");
  assert.ok(parsed.records[0].pretty.includes('\n  "type": "http"'));
  assert.equal(parsed.records[1].valid, false);
  assert.equal(parsed.records[2].line, 3);
});

test("sortWorkspaceEntries keeps folders first and sorts by name, size, and mtime", () => {
  const entries = [
    { name: "b.txt", dir: false, size: 100, mtime: 2000 },
    { name: "folderB", dir: true, size: 0, mtime: 1000 },
    { name: "a.txt", dir: false, size: 500, mtime: 3000 },
    { name: "folderA", dir: true, size: 0, mtime: 4000 },
  ];

  assert.deepEqual(
    sortWorkspaceEntries(entries, "name", "asc").map((e) => e.name),
    ["folderA", "folderB", "a.txt", "b.txt"],
  );
  assert.deepEqual(
    sortWorkspaceEntries(entries, "size", "desc").map((e) => e.name),
    ["folderA", "folderB", "a.txt", "b.txt"],
  );
  assert.deepEqual(
    sortWorkspaceEntries(entries, "size", "asc").map((e) => e.name),
    ["folderA", "folderB", "b.txt", "a.txt"],
  );
  assert.deepEqual(
    sortWorkspaceEntries(entries, "mtime", "desc").map((e) => e.name),
    ["folderA", "folderB", "a.txt", "b.txt"],
  );
  assert.deepEqual(
    sortWorkspaceEntries(entries, "mtime", "asc").map((e) => e.name),
    ["folderB", "folderA", "b.txt", "a.txt"],
  );
});
