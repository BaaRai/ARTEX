// How the workspace file sheet previews a file. The kind comes from the file
// name: /workspace/read returns text (up to 2 MiB) with no type, and images are
// loaded from /workspace/download.

export type WorkspacePreviewKind = "image" | "markdown" | "json" | "markup" | "text";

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
const MARKDOWN_EXTENSIONS = new Set(["md", "markdown"]);
const JSON_EXTENSIONS = new Set(["json", "jsonl", "ndjson", "har"]);
const MARKUP_EXTENSIONS = new Set(["html", "htm", "xhtml", "xml", "svg"]);

/** Largest image the sheet loads inline; a bigger one is offered as a download. */
export const IMAGE_PREVIEW_MAX_BYTES = 10 * 1024 * 1024;

// Above either limit, text is shown as one plain block: no line numbers, no
// highlighting and no rendered markdown. One element per line or per token
// for a file this size would stall the page.
export const HIGHLIGHT_MAX_CHARS = 200_000;
export const HIGHLIGHT_MAX_LINES = 5_000;

function extension(path: string): string {
  const name = path.slice(path.lastIndexOf("/") + 1);
  const dot = name.lastIndexOf(".");
  return dot > 0 ? name.slice(dot + 1).toLowerCase() : "";
}

/** The MIME type to preview path as an image with, or null when it is not a previewable image. */
export function workspaceImageType(path: string): string | null {
  return IMAGE_TYPES.get(extension(path)) ?? null;
}

export function workspacePreviewKind(path: string): WorkspacePreviewKind {
  const ext = extension(path);
  if (IMAGE_TYPES.has(ext)) return "image";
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
