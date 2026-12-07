import {
  extractLegacyOfficeText,
  MAX_ZIP_ENTRIES,
  parseDocx,
  parsePptx,
  parseRtf,
  parseXlsx,
  readZipEntries,
} from "./office-preview.ts";
import assert from "node:assert/strict";
import test from "node:test";
import { deflateRawSync } from "node:zlib";

function buildZip(files, { method = 0, overrideCdCount, spoofUncompSize } = {}) {
  const enc = new TextEncoder();
  const localParts = [];
  const cdParts = [];
  let offset = 0;
  for (const [name, content] of Object.entries(files)) {
    const nameBytes = enc.encode(name);
    const rawBytes = typeof content === "string" ? enc.encode(content) : content;
    const dataBytes = method === 8 ? new Uint8Array(deflateRawSync(rawBytes)) : rawBytes;
    const uncompHeader = spoofUncompSize ?? rawBytes.length;

    const local = new Uint8Array(30 + nameBytes.length + dataBytes.length);
    const lv = new DataView(local.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(8, method, true);
    lv.setUint32(18, dataBytes.length, true);
    lv.setUint32(22, uncompHeader, true);
    lv.setUint16(26, nameBytes.length, true);
    local.set(nameBytes, 30);
    local.set(dataBytes, 30 + nameBytes.length);
    localParts.push(local);

    const cd = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(cd.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(10, method, true);
    cv.setUint32(20, dataBytes.length, true);
    cv.setUint32(24, uncompHeader, true);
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
  ev.setUint16(8, overrideCdCount ?? cdParts.length, true);
  ev.setUint16(10, overrideCdCount ?? cdParts.length, true);
  ev.setUint32(12, cdSize, true);
  ev.setUint32(16, offset, true);

  const out = new Uint8Array(offset + cdSize + eocd.length);
  let pos = 0;
  for (const p of [...localParts, ...cdParts, eocd]) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
}

test("parseXlsx extracts sheet names, shared strings, and cell values", async () => {
  const zip = buildZip({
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

test("parseDocx extracts headings, formatted runs, and safely ignores invalid XML entities", async () => {
  const zip = buildZip({
    "word/document.xml":
      '<w:document><w:body><w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Report &#99999999; &#xD800;</w:t></w:r></w:p><w:p><w:r><w:rPr><w:b/></w:rPr><w:t>Hello</w:t></w:r></w:p></w:body></w:document>',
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
  const zip = buildZip({
    "ppt/slides/slide1.xml": "<p:sld><a:p><a:t>Overview</a:t></a:p><a:p><a:t>Point one</a:t></a:p></p:sld>",
  });
  const pres = await parsePptx(zip);
  assert.equal(pres.slides.length, 1);
  assert.equal(pres.slides[0].title, "Overview");
  assert.deepEqual(pres.slides[0].paragraphs, ["Point one"]);
});

test("readZipEntries rejects deflate zip bombs even with spoofed uncompressed size headers", async () => {
  // 512 KiB of zeroes compresses to ~500 bytes (>1000x ratio, far above MAX_ZIP_COMPRESSION_RATIO=100).
  const bombPayload = new Uint8Array(512 * 1024);
  const bombZip = buildZip({ "xl/worksheets/sheet1.xml": bombPayload }, { method: 8, spoofUncompSize: 1024 });
  await assert.rejects(() => readZipEntries(bombZip), /limit/i);
});

test("readZipEntries rejects archives exceeding MAX_ZIP_ENTRIES", async () => {
  const zip = buildZip({ "a.xml": "<a/>" }, { overrideCdCount: MAX_ZIP_ENTRIES + 1 });
  await assert.rejects(() => readZipEntries(zip), /too many entries/i);
});

test("readZipEntries skips path-traversal entry names", async () => {
  const zip = buildZip({
    "../../etc/passwd": "root:x:0:0",
    "word/document.xml": "<w:document/>",
  });
  const entries = await readZipEntries(zip);
  assert.equal(entries.has("../../etc/passwd"), false);
  assert.equal(entries.has("word/document.xml"), true);
});

test("parseRtf decodes German umlauts and bounds deeply nested groups", () => {
  const doc = parseRtf("{\\rtf1\\ansi{\\fonttbl{\\f0 Arial;}}Gr\\'fc\\'dfe aus M\\'fcnchen\\par Zweite Zeile}");
  assert.deepEqual(doc.blocks, [
    { type: "paragraph", runs: [{ text: "Grüße aus München" }] },
    { type: "paragraph", runs: [{ text: "Zweite Zeile" }] },
  ]);

  const deep = `${"{".repeat(400)}Safe text${"}".repeat(400)}`;
  const deepDoc = parseRtf(deep);
  assert.equal(deepDoc.blocks.length, 1);
  assert.equal(deepDoc.blocks[0].runs[0].text, "Safe text");
});

test("extractLegacyOfficeText extracts readable UTF-16LE runs and handles truncated CFB bytes", () => {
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

  const truncated = extractLegacyOfficeText(new Uint8Array([0xd0, 0xcf, 0x11, 0xe0]));
  assert.equal(truncated.legacyNote, true);
  assert.equal(truncated.blocks.length, 0);
});
