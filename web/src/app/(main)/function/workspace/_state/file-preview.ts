// How the workspace file sheet previews a file. The kind comes from the file
// name: /workspace/read returns text (up to 2 MiB) with no type, and binary
// media/PDFs are loaded from /workspace/download with an allow-listed MIME type.

export type WorkspacePreviewKind =
  | "image"
  | "pdf"
  | "video"
  | "audio"
  | "spreadsheet"
  | "document"
  | "presentation"
  | "rtf"
  | "csv"
  | "markdown"
  | "json"
  | "markup"
  | "text";

// Raster images shown with <img>. SVG is left out on purpose: it can carry
// script, so it is shown as source (markup) instead of being rendered.
const IMAGE_TYPES = new Map([
  ["png", "image/png"],
  ["jpg", "image/jpeg"],
  ["jpeg", "image/jpeg"],
  ["gif", "image/gif"],
  ["webp", "image/webp"],
  ["bmp", "image/bmp"],
  ["ico", "image/x-icon"],
  ["avif", "image/avif"],
]);
const PDF_TYPES = new Map([["pdf", "application/pdf"]]);
const VIDEO_TYPES = new Map([
  ["mp4", "video/mp4"],
  ["m4v", "video/mp4"],
  ["webm", "video/webm"],
  ["mov", "video/quicktime"],
  ["ogv", "video/ogg"],
]);
const AUDIO_TYPES = new Map([
  ["mp3", "audio/mpeg"],
  ["wav", "audio/wav"],
  ["ogg", "audio/ogg"],
  ["flac", "audio/flac"],
  ["m4a", "audio/mp4"],
  ["aac", "audio/aac"],
  ["opus", "audio/opus"],
  ["weba", "audio/webm"],
]);
const SPREADSHEET_TYPES = new Map([
  ["xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"],
  ["ods", "application/vnd.oasis.opendocument.spreadsheet"],
]);
const DOCUMENT_TYPES = new Map([
  ["docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"],
  ["odt", "application/vnd.oasis.opendocument.text"],
  ["doc", "application/msword"],
  ["xls", "application/vnd.ms-excel"],
  ["ppt", "application/vnd.ms-powerpoint"],
]);
const PRESENTATION_TYPES = new Map([
  ["pptx", "application/vnd.openxmlformats-officedocument.presentationml.presentation"],
]);
const RTF_EXTENSIONS = new Set(["rtf"]);
const HTML_EXTENSIONS = new Set(["html", "htm", "xhtml"]);
const JSONL_EXTENSIONS = new Set(["jsonl", "ndjson"]);
const CSV_EXTENSIONS = new Set(["csv", "tsv"]);
const MARKDOWN_EXTENSIONS = new Set(["md", "markdown"]);
const JSON_EXTENSIONS = new Set(["json", "jsonl", "ndjson", "har"]);
const MARKUP_EXTENSIONS = new Set(["html", "htm", "xhtml", "xml", "svg"]);

/** Largest image the sheet or grid thumbnail loads inline; a bigger one is offered as a download. */
export const IMAGE_PREVIEW_MAX_BYTES = 10 * 1024 * 1024;

/** Largest PDF loaded inline in the browser viewer. */
export const PDF_PREVIEW_MAX_BYTES = 50 * 1024 * 1024;

/** Largest Office document (.xlsx, .docx, .pptx, .ods, .odt, .doc, .xls, .ppt) loaded inline. */
export const OFFICE_PREVIEW_MAX_BYTES = 25 * 1024 * 1024;

/** Largest audio/video file loaded inline in the browser player. */
export const MEDIA_PREVIEW_MAX_BYTES = 100 * 1024 * 1024;

/** Maximum number of bytes loaded for binary hex/ASCII inspection. */
export const HEX_PREVIEW_BYTES = 64 * 1024;

/** Maximum rows rendered in the interactive CSV table before truncating. */
export const CSV_PREVIEW_MAX_ROWS = 1_000;

// Above either limit, text is shown as one plain block: no line numbers, no
// highlighting and no rendered markdown. One element per line or per token
// for a file this size would stall the page.
export const HIGHLIGHT_MAX_CHARS = 200_000;
export const HIGHLIGHT_MAX_LINES = 5_000;

export function workspaceFileExtension(path: string): string {
  const name = path.slice(path.lastIndexOf("/") + 1);
  const dot = name.lastIndexOf(".");
  return dot > 0 ? name.slice(dot + 1).toLowerCase() : "";
}

/** The MIME type to preview path as an image with, or null when it is not a previewable image. */
export function workspaceImageType(path: string): string | null {
  return IMAGE_TYPES.get(workspaceFileExtension(path)) ?? null;
}

/** The MIME type to preview path as a PDF with, or null when it is not a PDF. */
export function workspacePdfType(path: string): string | null {
  return PDF_TYPES.get(workspaceFileExtension(path)) ?? null;
}

/** The MIME type to preview path as a video with, or null when it is not a previewable video. */
export function workspaceVideoType(path: string): string | null {
  return VIDEO_TYPES.get(workspaceFileExtension(path)) ?? null;
}

/** The MIME type to preview path as audio with, or null when it is not a previewable audio file. */
export function workspaceAudioType(path: string): string | null {
  return AUDIO_TYPES.get(workspaceFileExtension(path)) ?? null;
}

/** Whether path is an HTML document eligible for sandboxed rendered preview. */
export function isWorkspaceHtml(path?: string): boolean {
  return path ? HTML_EXTENSIONS.has(workspaceFileExtension(path)) : false;
}

/** Whether path is a newline-delimited JSON file (.jsonl / .ndjson). */
export function isWorkspaceJsonl(path?: string): boolean {
  return path ? JSONL_EXTENSIONS.has(workspaceFileExtension(path)) : false;
}

/** Returns the binary preview kind & MIME type for files that skip /workspace/read. */
export function workspaceBinaryPreviewType(
  path: string,
): { kind: "image" | "pdf" | "video" | "audio" | "spreadsheet" | "document" | "presentation"; type: string } | null {
  const ext = workspaceFileExtension(path);
  const img = IMAGE_TYPES.get(ext);
  if (img) return { kind: "image", type: img };
  const pdf = PDF_TYPES.get(ext);
  if (pdf) return { kind: "pdf", type: pdf };
  const video = VIDEO_TYPES.get(ext);
  if (video) return { kind: "video", type: video };
  const audio = AUDIO_TYPES.get(ext);
  if (audio) return { kind: "audio", type: audio };
  const sheet = SPREADSHEET_TYPES.get(ext);
  if (sheet) return { kind: "spreadsheet", type: sheet };
  const doc = DOCUMENT_TYPES.get(ext);
  if (doc) return { kind: "document", type: doc };
  const pres = PRESENTATION_TYPES.get(ext);
  if (pres) return { kind: "presentation", type: pres };
  return null;
}

export function workspacePreviewKind(path: string): WorkspacePreviewKind {
  const ext = workspaceFileExtension(path);
  if (IMAGE_TYPES.has(ext)) return "image";
  if (PDF_TYPES.has(ext)) return "pdf";
  if (VIDEO_TYPES.has(ext)) return "video";
  if (AUDIO_TYPES.has(ext)) return "audio";
  if (SPREADSHEET_TYPES.has(ext)) return "spreadsheet";
  if (DOCUMENT_TYPES.has(ext)) return "document";
  if (PRESENTATION_TYPES.has(ext)) return "presentation";
  if (RTF_EXTENSIONS.has(ext)) return "rtf";
  if (CSV_EXTENSIONS.has(ext)) return "csv";
  if (MARKDOWN_EXTENSIONS.has(ext)) return "markdown";
  if (JSON_EXTENSIONS.has(ext)) return "json";
  if (MARKUP_EXTENSIONS.has(ext)) return "markup";
  return "text";
}

/** Whether text is small enough to show with line numbers, highlighting or rendered markdown. */
export function canHighlight(content: string): boolean {
  if (content.length > HIGHLIGHT_MAX_CHARS) return false;
  let lines = 1;
  for (let i = content.indexOf("\n"); i !== -1; i = content.indexOf("\n", i + 1)) {
    lines++;
    if (lines > HIGHLIGHT_MAX_LINES) return false;
  }
  return true;
}

/** How much of the end of a file over the server's 2 MiB read limit the sheet shows. */
export const TAIL_PREVIEW_BYTES = 256 * 1024;

/**
 * Decodes the end of a file for the tail view, dropping the first line
 * because the cut usually lands inside it. Returns null when the bytes look
 * binary: a NUL byte or invalid UTF-8, the same test /workspace/read uses. A
 * multi-byte character cut off at the very end (a log still being written)
 * is left out rather than counted as invalid.
 */
export function decodeTail(bytes: Uint8Array): string | null {
  if (bytes.includes(0)) return null;
  let start = bytes.indexOf(0x0a) + 1;
  if (start === 0) {
    // One long line: skip only the cut character's continuation bytes.
    while (start < bytes.length && (bytes[start] & 0xc0) === 0x80) start++;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(start), { stream: true });
  } catch {
    return null;
  }
}

export interface ParsedCsv {
  headers: string[];
  rows: string[][];
  delimiter: string;
  truncated: boolean;
  totalColumns: number;
}

function detectCsvDelimiter(content: string): string {
  // Inspect the first non-empty line outside quotes to choose between ',', ';', and '\t'.
  const candidates = [",", ";", "\t"];
  const counts = new Map<string, number>(candidates.map((c) => [c, 0]));
  let inQuotes = false;
  for (let i = 0; i < content.length; i++) {
    const ch = content[i];
    if (ch === '"') {
      if (inQuotes && content[i + 1] === '"') {
        i++;
      } else {
        inQuotes = !inQuotes;
      }
      continue;
    }
    if (!inQuotes && (ch === "\n" || ch === "\r")) {
      if (i > 0) break;
      continue;
    }
    if (!inQuotes && counts.has(ch)) {
      counts.set(ch, (counts.get(ch) ?? 0) + 1);
    }
  }
  let best = ",";
  let bestCount = 0;
  for (const [delim, count] of counts) {
    if (count > bestCount) {
      best = delim;
      bestCount = count;
    }
  }
  return best;
}

/**
 * Parses CSV or TSV text (RFC-4180 style with quoted fields and escaped `""`)
 * into a header row and data rows, capping at maxRows so large files stay responsive.
 */
export function parseCsv(content: string, options?: { delimiter?: string; maxRows?: number }): ParsedCsv {
  const cleaned = content.startsWith("\uFEFF") ? content.slice(1) : content;
  const delimiter = options?.delimiter ?? detectCsvDelimiter(cleaned);
  const maxRows = options?.maxRows ?? CSV_PREVIEW_MAX_ROWS;
  if (!cleaned.trim()) {
    return { headers: [], rows: [], delimiter, truncated: false, totalColumns: 0 };
  }

  const allRows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let inQuotes = false;
  let truncated = false;

  const pushRow = () => {
    row.push(field);
    field = "";
    // Skip a single trailing empty line caused by a final newline.
    allRows.push(row);
    row = [];
  };

  for (let i = 0; i < cleaned.length; i++) {
    const ch = cleaned[i];
    if (inQuotes) {
      if (ch === '"') {
        if (cleaned[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"' && field === "") {
      inQuotes = true;
    } else if (ch === delimiter) {
      row.push(field);
      field = "";
    } else if (ch === "\r" || ch === "\n") {
      if (ch === "\r" && cleaned[i + 1] === "\n") i++;
      pushRow();
      // Header + maxRows data rows; if more content remains, stop early.
      if (allRows.length > maxRows && i < cleaned.length - 1) {
        truncated = true;
        break;
      }
    } else {
      field += ch;
    }
  }

  if (!truncated && (field !== "" || row.length > 0)) {
    pushRow();
  }

  const headers = allRows[0] ?? [];
  const rows = allRows.slice(1, maxRows + 1);
  if (allRows.length - 1 > maxRows) truncated = true;

  let totalColumns = headers.length;
  for (const r of rows) {
    if (r.length > totalColumns) totalColumns = r.length;
  }

  return { headers, rows, delimiter, truncated, totalColumns };
}

export interface HexDumpRow {
  offset: string;
  hex: string;
  ascii: string;
}

/** Formats binary bytes into classic offset / hex / printable-ASCII rows. */
export function formatHexDump(bytes: Uint8Array, bytesPerRow = 16): HexDumpRow[] {
  const rows: HexDumpRow[] = [];
  for (let i = 0; i < bytes.length; i += bytesPerRow) {
    const slice = bytes.subarray(i, Math.min(i + bytesPerRow, bytes.length));
    const offset = i.toString(16).padStart(8, "0");
    let hex = "";
    let ascii = "";
    for (let j = 0; j < bytesPerRow; j++) {
      if (j === 8) hex += " ";
      if (j < slice.length) {
        const b = slice[j];
        hex += `${b.toString(16).padStart(2, "0")} `;
        ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
      } else {
        hex += "   ";
      }
    }
    rows.push({ offset, hex: hex.trimEnd(), ascii });
  }
  return rows;
}

export const JSONL_PREVIEW_MAX_RECORDS = 500;

export interface JsonlRecord {
  line: number;
  raw: string;
  pretty: string;
  valid: boolean;
  summary: string;
}

export interface ParsedJsonl {
  records: JsonlRecord[];
  totalLines: number;
  truncated: boolean;
}

const JSONL_SUMMARY_KEYS = [
  "type",
  "kind",
  "role",
  "event",
  "level",
  "template-id",
  "template_id",
  "method",
  "status_code",
  "status",
  "url",
  "host",
  "name",
  "title",
  "id",
];

function summarizeJsonObject(value: unknown): string {
  if (!value || typeof value !== "object" || Array.isArray(value)) return "";
  const obj = value as Record<string, unknown>;
  const parts: string[] = [];
  for (const key of JSONL_SUMMARY_KEYS) {
    const v = obj[key];
    if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
      const str = String(v).trim();
      if (str) parts.push(str.length > 60 ? `${str.slice(0, 57)}…` : str);
      if (parts.length >= 3) break;
    }
  }
  return parts.join(" · ");
}

/**
 * Parses newline-delimited JSON (.jsonl / .ndjson) into pretty-printed records
 * with extracted 1-line summaries, capped at maxRecords for responsiveness.
 */
export function parseJsonl(content: string, maxRecords = JSONL_PREVIEW_MAX_RECORDS): ParsedJsonl {
  const lines = content.replaceAll("\r\n", "\n").split("\n");
  const records: JsonlRecord[] = [];
  let totalLines = 0;
  let truncated = false;

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i].trim();
    if (!raw) continue;
    totalLines++;
    if (records.length >= maxRecords) {
      truncated = true;
      continue;
    }
    try {
      const parsed: unknown = JSON.parse(raw);
      records.push({
        line: i + 1,
        raw,
        pretty: JSON.stringify(parsed, null, 2),
        valid: true,
        summary: summarizeJsonObject(parsed),
      });
    } catch {
      records.push({
        line: i + 1,
        raw,
        pretty: raw,
        valid: false,
        summary: "",
      });
    }
  }

  return { records, totalLines, truncated };
}

export type WorkspaceSortField = "name" | "size" | "mtime";
export type WorkspaceSortDirection = "asc" | "desc";

export interface SortableWorkspaceEntry {
  name: string;
  dir: boolean;
  size: number;
  mtime: number;
}

/**
 * Sorts workspace entries while keeping folders grouped before files.
 * Uses numeric-aware case-insensitive name comparison as both primary (for
 * "name") and tie-breaker ordering.
 */
export function sortWorkspaceEntries<T extends SortableWorkspaceEntry>(
  entries: readonly T[],
  field: WorkspaceSortField,
  direction: WorkspaceSortDirection,
): T[] {
  const dirSign = direction === "asc" ? 1 : -1;
  return [...entries].sort((a, b) => {
    if (a.dir !== b.dir) return a.dir ? -1 : 1;
    let cmp = 0;
    if (field === "size") {
      cmp = a.size - b.size;
    } else if (field === "mtime") {
      cmp = a.mtime - b.mtime;
    } else {
      cmp = a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" });
    }
    if (cmp !== 0) return cmp * dirSign;
    return a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" });
  });
}
