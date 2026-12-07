// Zero-dependency browser + Node.js parsers for common office formats:
// - OOXML ZIP archives: .xlsx, .docx, .pptx
// - OpenDocument ZIP archives: .ods, .odt
// - Rich Text Format: .rtf
// - Legacy binary MS Office (OLE2): .doc, .xls, .ppt (readable text extraction)

export const MAX_ZIP_ENTRIES = 2_000;
export const MAX_ZIP_ENTRY_BYTES = 10 * 1024 * 1024;
export const MAX_ZIP_TOTAL_BYTES = 25 * 1024 * 1024;
export const MAX_ZIP_COMPRESSION_RATIO = 100;
const MAX_SHEET_ROWS = 1_000;
const MAX_RTF_CHARS = 2 * 1024 * 1024;
const MAX_LEGACY_SCAN_BYTES = 4 * 1024 * 1024;

export interface OfficeSheet {
  name: string;
  rows: string[][];
  totalColumns: number;
  truncated: boolean;
}

export interface OfficeSpreadsheet {
  sheets: OfficeSheet[];
}

export interface OfficeTextRun {
  text: string;
  bold?: boolean;
  italic?: boolean;
  underline?: boolean;
}

export type OfficeDocBlock =
  | { type: "heading"; level: 1 | 2 | 3 | 4; text: string }
  | { type: "paragraph"; runs: OfficeTextRun[] }
  | { type: "list_item"; runs: OfficeTextRun[] }
  | { type: "table"; rows: string[][] };

export interface OfficeDocument {
  blocks: OfficeDocBlock[];
  legacyNote?: boolean;
}

export interface OfficeSlide {
  index: number;
  title: string;
  paragraphs: string[];
}

export interface OfficePresentation {
  slides: OfficeSlide[];
}

function safeCodePoint(cp: number): string {
  if (!Number.isFinite(cp) || cp < 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return "";
  return String.fromCodePoint(cp);
}

function decodeXmlEntities(s: string): string {
  return s
    .replaceAll("&amp;", "&")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&quot;", '"')
    .replaceAll("&apos;", "'")
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex: string) => safeCodePoint(Number.parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_, dec: string) => safeCodePoint(Number.parseInt(dec, 10)));
}

async function inflateRaw(data: Uint8Array, maxBytes: number): Promise<Uint8Array> {
  const ds = new DecompressionStream("deflate-raw");
  const writer = ds.writable.getWriter();
  // Copy into a plain ArrayBuffer-backed view so TypeScript's BufferSource check is satisfied.
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const writePromise = writer.write(copy).then(() => writer.close());
  const reader = ds.readable.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error("Archive entry exceeds preview size limit.");
      }
      chunks.push(value);
    }
    await writePromise;
  } catch (err) {
    void writePromise.catch(() => undefined);
    throw err;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

/**
 * Reads selected entries from a ZIP archive (store or deflate) with strict
 * uncompressed-size limits to guard against zip bombs.
 */
export async function readZipEntries(
  bytes: Uint8Array,
  filter?: (name: string) => boolean,
): Promise<Map<string, Uint8Array>> {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  // Locate End of Central Directory record (0x06054b50) within last 64 KiB + 22 bytes.
  const minPos = Math.max(0, bytes.byteLength - 65557);
  let eocd = -1;
  for (let i = bytes.byteLength - 22; i >= minPos; i--) {
    if (view.getUint32(i, true) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new Error("Not a valid ZIP/Office archive.");

  const cdCount = view.getUint16(eocd + 10, true);
  if (cdCount > MAX_ZIP_ENTRIES) {
    throw new Error("Archive contains too many entries.");
  }
  const cdOffset = view.getUint32(eocd + 16, true);
  const decoder = new TextDecoder("utf-8");
  const out = new Map<string, Uint8Array>();

  let pos = cdOffset;
  let totalOut = 0;
  for (let idx = 0; idx < cdCount && pos + 46 <= bytes.byteLength; idx++) {
    if (view.getUint32(pos, true) !== 0x02014b50) break;
    const method = view.getUint16(pos + 10, true);
    const compSize = view.getUint32(pos + 20, true);
    const uncompSize = view.getUint32(pos + 24, true);
    const nameLen = view.getUint16(pos + 28, true);
    const extraLen = view.getUint16(pos + 30, true);
    const commentLen = view.getUint16(pos + 32, true);
    const localOffset = view.getUint32(pos + 42, true);
    const name = decoder.decode(bytes.subarray(pos + 46, pos + 46 + nameLen));
    pos += 46 + nameLen + extraLen + commentLen;

    if (
      !name ||
      name.endsWith("/") ||
      name.startsWith("/") ||
      name.includes("\\") ||
      name.split("/").includes("..") ||
      (filter && !filter(name))
    ) {
      continue;
    }
    if (method === 8 && compSize > 0 && uncompSize > 64 * 1024 && uncompSize / compSize > MAX_ZIP_COMPRESSION_RATIO) {
      throw new Error("Archive compression ratio exceeds safety limit.");
    }
    if (uncompSize > MAX_ZIP_ENTRY_BYTES || totalOut + uncompSize > MAX_ZIP_TOTAL_BYTES) {
      throw new Error("Archive entry exceeds preview size limit.");
    }
    if (localOffset + 30 > bytes.byteLength || view.getUint32(localOffset, true) !== 0x04034b50) continue;

    const localNameLen = view.getUint16(localOffset + 26, true);
    const localExtraLen = view.getUint16(localOffset + 28, true);
    const dataStart = localOffset + 30 + localNameLen + localExtraLen;
    if (dataStart + compSize > bytes.byteLength) continue;
    const comp = bytes.subarray(dataStart, dataStart + compSize);

    let raw: Uint8Array;
    if (method === 0) {
      raw = comp;
    } else if (method === 8) {
      const remaining = Math.min(MAX_ZIP_ENTRY_BYTES, MAX_ZIP_TOTAL_BYTES - totalOut);
      const ratioCap = compSize > 0 ? Math.max(64 * 1024, compSize * MAX_ZIP_COMPRESSION_RATIO) : remaining;
      raw = await inflateRaw(comp, Math.min(remaining, ratioCap));
    } else {
      continue;
    }
    totalOut += raw.byteLength;
    out.set(name, raw);
  }
  return out;
}

function colLettersToIndex(ref: string): number {
  let col = 0;
  for (let i = 0; i < ref.length; i++) {
    const code = ref.charCodeAt(i);
    if (code >= 65 && code <= 90) {
      col = col * 26 + (code - 64);
    } else if (code >= 97 && code <= 122) {
      col = col * 26 + (code - 96);
    } else {
      break;
    }
  }
  return col - 1;
}

function parseSharedStrings(xml: string): string[] {
  const out: string[] = [];
  for (const siMatch of xml.matchAll(/<si\b[^>]*>([\s\S]*?)<\/si>/g)) {
    const parts: string[] = [];
    for (const tMatch of siMatch[1].matchAll(/<t\b[^>]*>([\s\S]*?)<\/t>/g)) {
      parts.push(decodeXmlEntities(tMatch[1]));
    }
    out.push(parts.join(""));
  }
  return out;
}

function parseWorksheetXml(xml: string, sharedStrings: string[], name: string): OfficeSheet {
  const rows: string[][] = [];
  let totalColumns = 0;
  let truncated = false;

  for (const rowMatch of xml.matchAll(/<row\b[^>]*>([\s\S]*?)<\/row>/g)) {
    if (rows.length >= MAX_SHEET_ROWS) {
      truncated = true;
      break;
    }
    const row: string[] = [];
    let nextCol = 0;
    for (const cellMatch of rowMatch[1].matchAll(/<c\b([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/g)) {
      const attrs = cellMatch[1];
      const inner = cellMatch[2] ?? "";
      const refMatch = /\br="([A-Za-z]+)\d+"/.exec(attrs);
      const colIdx = refMatch ? colLettersToIndex(refMatch[1]) : nextCol;
      const typeMatch = /\bt="([^"]+)"/.exec(attrs);
      const cellType = typeMatch ? typeMatch[1] : "";

      let value = "";
      if (cellType === "s") {
        const vMatch = /<v[^>]*>([\s\S]*?)<\/v>/.exec(inner);
        const idx = vMatch ? Number.parseInt(vMatch[1].trim(), 10) : -1;
        value = idx >= 0 && idx < sharedStrings.length ? sharedStrings[idx] : "";
      } else if (cellType === "inlineStr") {
        const parts: string[] = [];
        for (const tMatch of inner.matchAll(/<t\b[^>]*>([\s\S]*?)<\/t>/g)) {
          parts.push(decodeXmlEntities(tMatch[1]));
        }
        value = parts.join("");
      } else if (cellType === "b") {
        const vMatch = /<v[^>]*>([\s\S]*?)<\/v>/.exec(inner);
        value = vMatch && vMatch[1].trim() === "1" ? "TRUE" : "FALSE";
      } else {
        const vMatch = /<v[^>]*>([\s\S]*?)<\/v>/.exec(inner);
        value = vMatch ? decodeXmlEntities(vMatch[1]) : "";
      }

      if (colIdx >= 0 && colIdx < 200) {
        while (row.length < colIdx) row.push("");
        row[colIdx] = value;
        nextCol = colIdx + 1;
      }
    }
    if (row.length > totalColumns) totalColumns = row.length;
    rows.push(row);
  }

  return { name, rows, totalColumns, truncated };
}

/** Parses an Excel .xlsx workbook into sheets with rows and column counts. */
export async function parseXlsx(bytes: Uint8Array): Promise<OfficeSpreadsheet> {
  const entries = await readZipEntries(
    bytes,
    (n) =>
      n === "xl/workbook.xml" ||
      n === "xl/_rels/workbook.xml.rels" ||
      n === "xl/sharedStrings.xml" ||
      (n.startsWith("xl/worksheets/") && n.endsWith(".xml")),
  );
  const decoder = new TextDecoder("utf-8");
  const sharedStrings = entries.has("xl/sharedStrings.xml")
    ? parseSharedStrings(decoder.decode(entries.get("xl/sharedStrings.xml")))
    : [];

  // Resolve relationship IDs -> worksheet paths.
  const rels = new Map<string, string>();
  if (entries.has("xl/_rels/workbook.xml.rels")) {
    const relXml = decoder.decode(entries.get("xl/_rels/workbook.xml.rels"));
    for (const m of relXml.matchAll(/<Relationship\b([^>]+)\/>/g)) {
      const id = /\bId="([^"]+)"/.exec(m[1])?.[1];
      const target = /\bTarget="([^"]+)"/.exec(m[1])?.[1];
      if (id && target) {
        const normalized = target.replace(/^\/+/, "");
        rels.set(id, normalized.startsWith("xl/") ? normalized : `xl/${normalized}`);
      }
    }
  }

  const sheetSpecs: { name: string; path: string }[] = [];
  if (entries.has("xl/workbook.xml")) {
    const wbXml = decoder.decode(entries.get("xl/workbook.xml"));
    for (const m of wbXml.matchAll(/<sheet\b([^>]+)\/>/g)) {
      const name = decodeXmlEntities(/\bname="([^"]+)"/.exec(m[1])?.[1] ?? "Sheet");
      const rId = /\br:id="([^"]+)"/.exec(m[1])?.[1];
      const path = rId ? rels.get(rId) : undefined;
      if (path && entries.has(path)) {
        sheetSpecs.push({ name, path });
      }
    }
  }

  // Fallback: discover xl/worksheets/sheet*.xml directly.
  if (sheetSpecs.length === 0) {
    const paths = [...entries.keys()]
      .filter((k) => k.startsWith("xl/worksheets/") && k.endsWith(".xml"))
      .sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
    for (let i = 0; i < paths.length; i++) {
      sheetSpecs.push({ name: `Sheet ${i + 1}`, path: paths[i] });
    }
  }

  const sheets = sheetSpecs.map((spec) =>
    parseWorksheetXml(decoder.decode(entries.get(spec.path)), sharedStrings, spec.name),
  );
  return { sheets };
}

/** Parses a LibreOffice Calc .ods spreadsheet into sheets. */
export async function parseOds(bytes: Uint8Array): Promise<OfficeSpreadsheet> {
  const entries = await readZipEntries(bytes, (n) => n === "content.xml");
  const raw = entries.get("content.xml");
  if (!raw) throw new Error("Missing content.xml in ODS archive.");
  const xml = new TextDecoder("utf-8").decode(raw);
  const sheets: OfficeSheet[] = [];

  for (const tblMatch of xml.matchAll(/<table:table\b([^>]*)>([\s\S]*?)<\/table:table>/g)) {
    const name = decodeXmlEntities(/\btable:name="([^"]+)"/.exec(tblMatch[1])?.[1] ?? `Sheet ${sheets.length + 1}`);
    const rows: string[][] = [];
    let totalColumns = 0;
    let truncated = false;

    for (const rowMatch of tblMatch[2].matchAll(/<table:table-row\b[^>]*>([\s\S]*?)<\/table:table-row>/g)) {
      if (rows.length >= MAX_SHEET_ROWS) {
        truncated = true;
        break;
      }
      const row: string[] = [];
      for (const cellMatch of rowMatch[1].matchAll(
        /<table:table-cell\b([^>]*?)(?:\/>|>([\s\S]*?)<\/table:table-cell>)/g,
      )) {
        const repeat = Math.min(
          Number.parseInt(/\btable:number-columns-repeated="(\d+)"/.exec(cellMatch[1])?.[1] ?? "1", 10) || 1,
          50,
        );
        const inner = cellMatch[2] ?? "";
        const paras: string[] = [];
        for (const pMatch of inner.matchAll(/<text:p\b[^>]*>([\s\S]*?)<\/text:p>/g)) {
          paras.push(decodeXmlEntities(pMatch[1].replace(/<[^>]+>/g, "")));
        }
        const val = paras.join("\n");
        if (val === "" && repeat > 10) break;
        for (let r = 0; r < repeat && row.length < 200; r++) row.push(val);
      }
      while (row.length > 0 && row.at(-1) === "") row.pop();
      if (row.length > 0) {
        if (row.length > totalColumns) totalColumns = row.length;
        rows.push(row);
      }
    }
    sheets.push({ name, rows, totalColumns, truncated });
  }

  return { sheets };
}

function parseDocxParagraph(pXml: string): { style: string; isList: boolean; runs: OfficeTextRun[] } {
  const style = /<w:pStyle\b[^>]*w:val="([^"]+)"/.exec(pXml)?.[1] ?? "";
  const isList = /<w:numPr\b/.test(pXml);
  const runs: OfficeTextRun[] = [];

  for (const rMatch of pXml.matchAll(/<w:r\b[^>]*>([\s\S]*?)<\/w:r>/g)) {
    const rBody = rMatch[1];
    const rPr = /<w:rPr\b[^>]*>([\s\S]*?)<\/w:rPr>/.exec(rBody)?.[1] ?? "";
    const bold = /<w:b(?:\s|\/|>)/.test(rPr) && !/<w:b\b[^>]*w:val="(?:0|false)"/.test(rPr);
    const italic = /<w:i(?:\s|\/|>)/.test(rPr) && !/<w:i\b[^>]*w:val="(?:0|false)"/.test(rPr);
    const underline = /<w:u\b/.test(rPr) && !/<w:u\b[^>]*w:val="none"/.test(rPr);

    let text = "";
    for (const part of rBody.matchAll(/<w:t\b[^>]*>([\s\S]*?)<\/w:t>|<w:tab\b[^>]*\/>|<w:br\b[^>]*\/>/g)) {
      if (part[0].startsWith("<w:tab")) text += "\t";
      else if (part[0].startsWith("<w:br")) text += "\n";
      else text += decodeXmlEntities(part[1] ?? "");
    }
    if (text) runs.push({ text, bold, italic, underline });
  }
  return { style, isList, runs };
}

function headingLevelFromStyle(style: string): 1 | 2 | 3 | 4 | null {
  const lower = style.toLowerCase();
  if (lower === "title" || lower === "heading1" || lower === "heading 1" || lower === "berschrift1") return 1;
  if (lower === "subtitle" || lower === "heading2" || lower === "heading 2" || lower === "berschrift2") return 2;
  if (lower === "heading3" || lower === "heading 3" || lower === "berschrift3") return 3;
  if (lower.startsWith("heading") || lower.startsWith("berschrift")) return 4;
  return null;
}

/** Parses a Word .docx document into headings, formatted paragraphs, lists, and tables. */
export async function parseDocx(bytes: Uint8Array): Promise<OfficeDocument> {
  const entries = await readZipEntries(bytes, (n) => n === "word/document.xml");
  const raw = entries.get("word/document.xml");
  if (!raw) throw new Error("Missing word/document.xml in DOCX archive.");
  const xml = new TextDecoder("utf-8").decode(raw);
  const body = /<w:body\b[^>]*>([\s\S]*?)<\/w:body>/.exec(xml)?.[1] ?? xml;
  const blocks: OfficeDocBlock[] = [];

  for (const m of body.matchAll(/<w:tbl\b[^>]*>([\s\S]*?)<\/w:tbl>|<w:p\b[^>]*>([\s\S]*?)<\/w:p>/g)) {
    if (m[1] !== undefined) {
      const rows: string[][] = [];
      for (const tr of m[1].matchAll(/<w:tr\b[^>]*>([\s\S]*?)<\/w:tr>/g)) {
        const cells: string[] = [];
        for (const tc of tr[1].matchAll(/<w:tc\b[^>]*>([\s\S]*?)<\/w:tc>/g)) {
          const paras: string[] = [];
          for (const p of tc[1].matchAll(/<w:p\b[^>]*>([\s\S]*?)<\/w:p>/g)) {
            const parsed = parseDocxParagraph(p[1]);
            const txt = parsed.runs.map((r) => r.text).join("");
            if (txt) paras.push(txt);
          }
          cells.push(paras.join("\n"));
        }
        if (cells.length > 0) rows.push(cells);
      }
      if (rows.length > 0) blocks.push({ type: "table", rows });
      continue;
    }

    const parsed = parseDocxParagraph(m[2] ?? "");
    const plain = parsed.runs
      .map((r) => r.text)
      .join("")
      .trim();
    if (!plain) continue;
    const hLevel = headingLevelFromStyle(parsed.style);
    if (hLevel) {
      blocks.push({ type: "heading", level: hLevel, text: plain });
    } else if (parsed.isList) {
      blocks.push({ type: "list_item", runs: parsed.runs });
    } else {
      blocks.push({ type: "paragraph", runs: parsed.runs });
    }
  }

  return { blocks };
}

/** Parses a LibreOffice Writer .odt document into structured blocks. */
export async function parseOdt(bytes: Uint8Array): Promise<OfficeDocument> {
  const entries = await readZipEntries(bytes, (n) => n === "content.xml");
  const raw = entries.get("content.xml");
  if (!raw) throw new Error("Missing content.xml in ODT archive.");
  const xml = new TextDecoder("utf-8").decode(raw);
  const body = /<office:text\b[^>]*>([\s\S]*?)<\/office:text>/.exec(xml)?.[1] ?? xml;
  const blocks: OfficeDocBlock[] = [];

  for (const m of body.matchAll(
    /<table:table\b[^>]*>([\s\S]*?)<\/table:table>|<text:h\b([^>]*)>([\s\S]*?)<\/text:h>|<text:p\b[^>]*>([\s\S]*?)<\/text:p>/g,
  )) {
    if (m[1] !== undefined) {
      const rows: string[][] = [];
      for (const tr of m[1].matchAll(/<table:table-row\b[^>]*>([\s\S]*?)<\/table:table-row>/g)) {
        const cells: string[] = [];
        for (const tc of tr[1].matchAll(/<table:table-cell\b[^>]*>([\s\S]*?)<\/table:table-cell>/g)) {
          cells.push(
            decodeXmlEntities(
              tc[1]
                .replace(/<[^>]+>/g, " ")
                .replace(/\s+/g, " ")
                .trim(),
            ),
          );
        }
        if (cells.length > 0) rows.push(cells);
      }
      if (rows.length > 0) blocks.push({ type: "table", rows });
    } else if (m[3] !== undefined) {
      const levelNum = Number.parseInt(/\btext:outline-level="(\d+)"/.exec(m[2] ?? "")?.[1] ?? "2", 10);
      const level = Math.min(4, Math.max(1, levelNum)) as 1 | 2 | 3 | 4;
      const text = decodeXmlEntities(m[3].replace(/<[^>]+>/g, "")).trim();
      if (text) blocks.push({ type: "heading", level, text });
    } else if (m[4] !== undefined) {
      const text = decodeXmlEntities(m[4].replace(/<[^>]+>/g, "")).trim();
      if (text) blocks.push({ type: "paragraph", runs: [{ text }] });
    }
  }
  return { blocks };
}

/** Parses a PowerPoint .pptx presentation into ordered slide cards. */
export async function parsePptx(bytes: Uint8Array): Promise<OfficePresentation> {
  const entries = await readZipEntries(bytes, (n) => /^ppt\/slides\/slide\d+\.xml$/.test(n));
  const decoder = new TextDecoder("utf-8");
  const slidePaths = [...entries.keys()].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  const slides: OfficeSlide[] = [];

  for (let i = 0; i < slidePaths.length; i++) {
    const xml = decoder.decode(entries.get(slidePaths[i]));
    const paragraphs: string[] = [];
    for (const pMatch of xml.matchAll(/<a:p\b[^>]*>([\s\S]*?)<\/a:p>/g)) {
      const parts: string[] = [];
      for (const tMatch of pMatch[1].matchAll(/<a:t\b[^>]*>([\s\S]*?)<\/a:t>/g)) {
        parts.push(decodeXmlEntities(tMatch[1]));
      }
      const line = parts.join("").trim();
      if (line) paragraphs.push(line);
    }
    const title = paragraphs[0] ?? "";
    slides.push({
      index: i + 1,
      title,
      paragraphs: paragraphs.length > 1 ? paragraphs.slice(1) : [],
    });
  }
  return { slides };
}

// Windows-1252 lookup for 0x80..0x9F so German/European RTF & legacy .doc text renders accurately.
const WIN1252_EXTRA: Record<number, number> = {
  128: 0x20ac,
  130: 0x201a,
  131: 0x0192,
  132: 0x201e,
  133: 0x2026,
  134: 0x2020,
  135: 0x2021,
  136: 0x02c6,
  137: 0x2030,
  138: 0x0160,
  139: 0x2039,
  140: 0x0152,
  142: 0x017d,
  145: 0x2018,
  146: 0x2019,
  147: 0x201c,
  148: 0x201d,
  149: 0x2022,
  150: 0x2013,
  151: 0x2014,
  152: 0x02dc,
  153: 0x2122,
  154: 0x0161,
  155: 0x203a,
  156: 0x0153,
  158: 0x017e,
  159: 0x0178,
};

function decodeWin1252Byte(b: number): string {
  const mapped = WIN1252_EXTRA[b];
  return String.fromCharCode(mapped ?? b);
}

const RTF_SKIP_GROUPS = new Set([
  "fonttbl",
  "colortbl",
  "stylesheet",
  "info",
  "pict",
  "object",
  "header",
  "footer",
  "listtable",
  "listoverridetable",
  "revtbl",
  "rsidtbl",
  "generator",
  "datastore",
  "themedata",
  "colorschememapping",
]);

/** Extracts clean readable paragraphs from an RTF document. */
export function parseRtf(rawContent: string): OfficeDocument {
  const content = rawContent.length > MAX_RTF_CHARS ? rawContent.slice(0, MAX_RTF_CHARS) : rawContent;
  let out = "";
  let skipDepth = 0;
  let depth = 0;
  let i = 0;

  while (i < content.length) {
    const ch = content[i];
    if (ch === "{") {
      depth++;
      // Check if this group is a metadata/font/color table to skip.
      const peek = content.slice(i + 1, i + 32);
      const grpMatch = /^\\(?:\*\\)?([a-z]+)/.exec(peek);
      if (skipDepth === 0 && grpMatch && (peek.startsWith("\\*") || RTF_SKIP_GROUPS.has(grpMatch[1]))) {
        skipDepth = depth;
      }
      i++;
      continue;
    }
    if (ch === "}") {
      if (skipDepth === depth) skipDepth = 0;
      depth = Math.max(0, depth - 1);
      i++;
      continue;
    }
    if (skipDepth > 0) {
      i++;
      continue;
    }
    if (ch === "\r" || ch === "\n") {
      i++;
      continue;
    }
    if (ch === "\\") {
      const next = content[i + 1];
      if (!next) break;
      if (next === "\\" || next === "{" || next === "}") {
        out += next;
        i += 2;
        continue;
      }
      if (next === "~") {
        out += " ";
        i += 2;
        continue;
      }
      if (next === "'" && i + 3 < content.length) {
        const hex = Number.parseInt(content.slice(i + 2, i + 4), 16);
        if (!Number.isNaN(hex)) out += decodeWin1252Byte(hex);
        i += 4;
        continue;
      }
      const ctrl = /^\\([a-z]+)(-?\d+)? ?/.exec(content.slice(i));
      if (ctrl) {
        const word = ctrl[1];
        const param = ctrl[2] ? Number.parseInt(ctrl[2], 10) : null;
        if (word === "par" || word === "line") out += "\n";
        else if (word === "tab") out += "\t";
        else if (word === "u" && param !== null) {
          const code = param < 0 ? param + 65536 : param;
          out += String.fromCharCode(code);
          // Skip the fallback character after \uN.
          i += ctrl[0].length;
          if (content[i] === "\\") i += content[i + 1] === "'" ? 4 : 2;
          else if (i < content.length) i += 1;
          continue;
        }
        i += ctrl[0].length;
        continue;
      }
      i += 2;
      continue;
    }
    out += ch;
    i++;
  }

  const blocks: OfficeDocBlock[] = [];
  for (const line of out.split("\n")) {
    const trimmed = line.trim();
    if (trimmed) blocks.push({ type: "paragraph", runs: [{ text: trimmed }] });
  }
  return { blocks };
}

const LEGACY_NOISE =
  /^(?:Root Entry|WordDocument|1Table|0Table|Data|SummaryInformation|DocumentSummaryInformation|CompObj|Workbook|PowerPoint Document|Current User|Macros|MSWordDoc|Normal\.dotm?|Times New Roman|Calibri|Cambria|Arial|Helvetica|Verdana|Symbol|Wingdings|bjbj|HYPERLINK|MERGEFORMAT|PAGEREF|TOC\b)/i;

/**
 * Extracts readable text paragraphs from legacy binary MS Office files
 * (.doc, .xls, .ppt) by scanning UTF-16LE and Windows-1252 text runs.
 */
export function extractLegacyOfficeText(bytes: Uint8Array): OfficeDocument {
  const capped = bytes.byteLength > MAX_LEGACY_SCAN_BYTES ? bytes.subarray(0, MAX_LEGACY_SCAN_BYTES) : bytes;
  const candidates: string[] = [];

  // 1. Scan UTF-16LE runs (standard for Word 97-2003 & Excel Unicode strings).
  let buf = "";
  const flush = () => {
    const cleaned = buf.replace(/\s+/g, " ").trim();
    if (cleaned.length >= 6 && /[A-Za-zÀ-ÖØ-öø-ÿ0-9]{3,}/.test(cleaned) && !LEGACY_NOISE.test(cleaned)) {
      candidates.push(cleaned);
    }
    buf = "";
  };

  for (let i = 0; i + 1 < capped.length; i += 2) {
    const code = capped[i] | (capped[i + 1] << 8);
    if ((code >= 0x20 && code <= 0x7e) || (code >= 0xa0 && code <= 0x024f) || code === 0x20ac) {
      buf += String.fromCharCode(code);
    } else if (code === 0x0d || code === 0x0a || code === 0x09) {
      if (buf.length > 0) flush();
    } else {
      if (buf.length > 0) flush();
    }
  }
  if (buf.length > 0) flush();

  // 2. If few UTF-16LE runs were found, also scan Windows-1252 ASCII/Latin runs.
  if (candidates.length < 3) {
    let latin = "";
    const flushLatin = () => {
      const cleaned = latin.replace(/\s+/g, " ").trim();
      if (cleaned.length >= 8 && /[A-Za-zÀ-ÖØ-öø-ÿ]{3,}/.test(cleaned) && !LEGACY_NOISE.test(cleaned)) {
        candidates.push(cleaned);
      }
      latin = "";
    };
    for (let i = 0; i < capped.length; i++) {
      const b = capped[i];
      if ((b >= 0x20 && b <= 0x7e) || (b >= 0xc0 && b <= 0xff) || b === 0x80) {
        latin += decodeWin1252Byte(b);
      } else {
        if (latin.length > 0) flushLatin();
      }
    }
    if (latin.length > 0) flushLatin();
  }

  // Deduplicate adjacent identical strings and cap output size.
  const seen = new Set<string>();
  const blocks: OfficeDocBlock[] = [];
  for (const text of candidates) {
    if (seen.has(text)) continue;
    seen.add(text);
    blocks.push({ type: "paragraph", runs: [{ text }] });
    if (blocks.length >= 400) break;
  }

  return { blocks, legacyNote: true };
}
