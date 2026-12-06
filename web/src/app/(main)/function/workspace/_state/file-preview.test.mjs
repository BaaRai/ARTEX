import {
  canHighlight,
  decodeTail,
  formatHexDump,
  HIGHLIGHT_MAX_CHARS,
  HIGHLIGHT_MAX_LINES,
  parseCsv,
  workspaceAudioType,
  workspaceBinaryPreviewType,
  workspaceImageType,
  workspacePdfType,
  workspacePreviewKind,
  workspaceVideoType,
} from "./file-preview.ts";
import { detectSyntaxLanguage, syntaxLanguageFromFence, tokenizeLine, tryPrettyJson } from "./syntax-highlight.ts";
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

test("detectSyntaxLanguage maps common code and config extensions", () => {
  assert.equal(detectSyntaxLanguage("app/main.py"), "python");
  assert.equal(detectSyntaxLanguage("web/index.tsx"), "javascript");
  assert.equal(detectSyntaxLanguage("api/login.php"), "php");
  assert.equal(detectSyntaxLanguage("public/index.html"), "html");
  assert.equal(detectSyntaxLanguage("config/data.json"), "json");
  assert.equal(detectSyntaxLanguage("db/schema.sql"), "sql");
  assert.equal(detectSyntaxLanguage("deploy/docker-compose.yml"), "yaml");
  assert.equal(detectSyntaxLanguage("Dockerfile"), "shell");
  assert.equal(detectSyntaxLanguage("notes.txt"), "plain");
});

test("tokenizeLine highlights JSON, Python, PHP, and HTML tokens", () => {
  const json = tokenizeLine('  "ok": true, "n": 42', "json");
  assert.ok(json.some((t) => t.kind === "property" && t.text === '"ok"'));
  assert.ok(json.some((t) => t.kind === "boolean" && t.text === "true"));
  assert.ok(json.some((t) => t.kind === "number" && t.text === "42"));

  const py = tokenizeLine("def greet(name): # hi", "python");
  assert.ok(py.some((t) => t.kind === "keyword" && t.text === "def"));
  assert.ok(py.some((t) => t.kind === "function" && t.text === "greet"));
  assert.ok(py.some((t) => t.kind === "comment" && t.text === "# hi"));

  const php = tokenizeLine("<?php echo $user; ?>", "php");
  assert.ok(php.some((t) => t.kind === "tag" && t.text === "<?php"));
  assert.ok(php.some((t) => t.kind === "keyword" && t.text === "echo"));
  assert.ok(php.some((t) => t.kind === "variable" && t.text === "$user"));

  const html = tokenizeLine('<a href="https://example.com">link</a>', "html");
  assert.ok(html.some((t) => t.kind === "tag" && t.text === "a"));
  assert.ok(html.some((t) => t.kind === "property" && t.text === "href"));
  assert.ok(html.some((t) => t.kind === "string" && t.text === '"https://example.com"'));
});

test("tryPrettyJson formats minified JSON and ignores invalid text", () => {
  assert.equal(tryPrettyJson('{"a":1,"b":[true]}'), '{\n  "a": 1,\n  "b": [\n    true\n  ]\n}');
  assert.equal(tryPrettyJson("not json"), null);
});

test("syntaxLanguageFromFence resolves Markdown fenced code languages", () => {
  assert.equal(syntaxLanguageFromFence("language-python"), "python");
  assert.equal(syntaxLanguageFromFence("language-typescript"), "javascript");
  assert.equal(syntaxLanguageFromFence("bash"), "shell");
  assert.equal(syntaxLanguageFromFence("language-json"), "json");
  assert.equal(syntaxLanguageFromFence("language-unknown"), "plain");
  assert.equal(syntaxLanguageFromFence(""), "plain");
});
