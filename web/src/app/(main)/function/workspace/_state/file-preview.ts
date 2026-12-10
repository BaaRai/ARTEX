// How the workspace file sheet previews a file. The kind comes from the file
// name: /workspace/read returns text (up to 2 MiB) with no type, and images are
// loaded from /workspace/download.

export type WorkspacePreviewKind =
  | "image"
  | "spreadsheet"
  | "document"
  | "presentation"
  | "rtf"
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
const MARKDOWN_EXTENSIONS = new Set(["md", "markdown"]);
const JSON_EXTENSIONS = new Set(["json", "jsonl", "ndjson", "har"]);
const MARKUP_EXTENSIONS = new Set(["html", "htm", "xhtml", "xml", "svg"]);

/** Largest image the sheet loads inline; a bigger one is offered as a download. */
export const IMAGE_PREVIEW_MAX_BYTES = 10 * 1024 * 1024;

/** Largest Office document (.xlsx, .docx, .pptx, .ods, .odt, .doc, .xls, .ppt) loaded inline. */
export const OFFICE_PREVIEW_MAX_BYTES = 25 * 1024 * 1024;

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

/** Whether path is an HTML document eligible for sandboxed rendered preview. */
export function isWorkspaceHtml(path?: string): boolean {
  return path ? HTML_EXTENSIONS.has(workspaceFileExtension(path)) : false;
}

/** Returns the Office binary preview kind & MIME type for files that skip /workspace/read. */
export function workspaceOfficePreviewType(
  path: string,
): { kind: "spreadsheet" | "document" | "presentation"; type: string } | null {
  const ext = workspaceFileExtension(path);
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
  if (SPREADSHEET_TYPES.has(ext)) return "spreadsheet";
  if (DOCUMENT_TYPES.has(ext)) return "document";
  if (PRESENTATION_TYPES.has(ext)) return "presentation";
  if (RTF_EXTENSIONS.has(ext)) return "rtf";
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
