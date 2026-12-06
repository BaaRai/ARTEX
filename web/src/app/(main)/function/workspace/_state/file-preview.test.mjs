import {
  canHighlight,
  decodeTail,
  formatHexDump,
  HIGHLIGHT_MAX_CHARS,
  HIGHLIGHT_MAX_LINES,
  isWorkspaceHtml,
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
import { extractLegacyOfficeText, parseDocx, parsePptx, parseRtf, parseXlsx } from "./office-preview.ts";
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

function buildStoredZip(files) {
  const enc = new TextEncoder();
  const localParts = [];
  const cdParts = [];
  let offset = 0;
  for (const [name, content] of Object.entries(files)) {
    const nameBytes = enc.encode(name);
    const dataBytes = enc.encode(content);
    const local = new Uint8Array(30 + nameBytes.length + dataBytes.length);
    const lv = new DataView(local.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(8, 0, true); // store
    lv.setUint32(18, dataBytes.length, true);
    lv.setUint32(22, dataBytes.length, true);
    lv.setUint16(26, nameBytes.length, true);
    local.set(nameBytes, 30);
    local.set(dataBytes, 30 + nameBytes.length);
    localParts.push(local);

    const cd = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(cd.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(10, 0, true);
    cv.setUint32(20, dataBytes.length, true);
    cv.setUint32(24, dataBytes.length, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint32(42, offset, true);
    cd.set(nameBytes, 46);
    cdParts.push(cd);

    offset += local.length;
  }
  const cdSize = cdParts.reduce((s, p) => s + p.length, 0);
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, cdParts.length, true);
  ev.setUint16(10, cdParts.length, true);
  ev.setUint32(12, cdSize, true);
  ev.setUint32(16, offset, true);

  const total = offset + cdSize + eocd.length;
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of [...localParts, ...cdParts, eocd]) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
}

test("workspacePreviewKind recognizes office formats and HTML", () => {
  assert.equal(workspacePreviewKind("budget.xlsx"), "spreadsheet");
  assert.equal(workspacePreviewKind("sheet.ods"), "spreadsheet");
  assert.equal(workspacePreviewKind("contract.docx"), "document");
  assert.equal(workspacePreviewKind("memo.doc"), "document");
  assert.equal(workspacePreviewKind("legacy.xls"), "document");
  assert.equal(workspacePreviewKind("letter.odt"), "document");
  assert.equal(workspacePreviewKind("deck.pptx"), "presentation");
  assert.equal(workspacePreviewKind("notes.rtf"), "rtf");
  assert.equal(isWorkspaceHtml("page.htm"), true);
  assert.equal(isWorkspaceHtml("page.HTML"), true);
  assert.equal(isWorkspaceHtml("data.xml"), false);
});

test("parseXlsx extracts sheet names, shared strings, and cell values", async () => {
  const zip = buildStoredZip({
    "xl/workbook.xml": '<workbook><sheets><sheet name="Sales" r:id="rId1"/></sheets></workbook>',
    "xl/_rels/workbook.xml.rels":
      '<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>',
    "xl/sharedStrings.xml": "<sst><si><t>Item</t></si><si><t>Widget</t></si></sst>",
    "xl/worksheets/sheet1.xml":
      '<worksheet><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1"><v>Qty</v></c></row><row r="2"><c r="A2" t="s"><v>1</v></c><c r="B2"><v>42</v></c></row></sheetData></worksheet>',
  });
  const wb = await parseXlsx(zip);
  assert.equal(wb.sheets.length, 1);
  assert.equal(wb.sheets[0].name, "Sales");
  assert.deepEqual(wb.sheets[0].rows, [
    ["Item", "Qty"],
    ["Widget", "42"],
  ]);
});

test("parseDocx extracts headings, formatted runs, and tables", async () => {
  const zip = buildStoredZip({
    "word/document.xml":
      '<w:document><w:body><w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Report</w:t></w:r></w:p><w:p><w:r><w:rPr><w:b/></w:rPr><w:t>Hello</w:t></w:r></w:p></w:body></w:document>',
  });
  const doc = await parseDocx(zip);
  assert.equal(doc.blocks.length, 2);
  assert.deepEqual(doc.blocks[0], { type: "heading", level: 1, text: "Report" });
  assert.deepEqual(doc.blocks[1], {
    type: "paragraph",
    runs: [{ text: "Hello", bold: true, italic: false, underline: false }],
  });
});

test("parsePptx extracts slide titles and bullet text", async () => {
  const zip = buildStoredZip({
    "ppt/slides/slide1.xml": "<p:sld><a:p><a:t>Overview</a:t></a:p><a:p><a:t>Point one</a:t></a:p></p:sld>",
  });
  const pres = await parsePptx(zip);
  assert.equal(pres.slides.length, 1);
  assert.equal(pres.slides[0].title, "Overview");
  assert.deepEqual(pres.slides[0].paragraphs, ["Point one"]);
});

test("parseRtf decodes German umlauts and paragraphs", () => {
  const doc = parseRtf("{\\rtf1\\ansi{\\fonttbl{\\f0 Arial;}}Gr\\'fc\\'dfe aus M\\'fcnchen\\par Zweite Zeile}");
  assert.deepEqual(doc.blocks, [
    { type: "paragraph", runs: [{ text: "Grüße aus München" }] },
    { type: "paragraph", runs: [{ text: "Zweite Zeile" }] },
  ]);
});

test("extractLegacyOfficeText extracts readable UTF-16LE runs from binary .doc bytes", () => {
  const text = "Confidential Invoice 2026";
  const bytes = new Uint8Array(text.length * 2 + 4);
  bytes[0] = 0xd0;
  bytes[1] = 0xcf;
  for (let i = 0; i < text.length; i++) {
    bytes[2 + i * 2] = text.charCodeAt(i);
    bytes[2 + i * 2 + 1] = 0;
  }
  const doc = extractLegacyOfficeText(bytes);
  assert.equal(doc.legacyNote, true);
  assert.equal(doc.blocks[0].type, "paragraph");
  assert.equal(doc.blocks[0].runs[0].text, text);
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
