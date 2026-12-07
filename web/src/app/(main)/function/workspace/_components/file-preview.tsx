"use client";

import * as React from "react";

import {
  BracesIcon,
  CheckIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  CodeIcon,
  CopyIcon,
  DownloadIcon,
  ExternalLinkIcon,
  ImageOff,
  SearchIcon,
  TableIcon,
  WrapTextIcon,
} from "lucide-react";
import { toast } from "sonner";

import { JsonBody, MarkupBody } from "@/components/http-code-block";
import { Markdown } from "@/components/markdown";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatBytes } from "@/lib/format";
import { cn, copyText } from "@/lib/utils";

import {
  canHighlight,
  decodeTail,
  formatHexDump,
  HEX_PREVIEW_BYTES,
  IMAGE_PREVIEW_MAX_BYTES,
  isWorkspaceJsonl,
  type JsonlRecord,
  MEDIA_PREVIEW_MAX_BYTES,
  PDF_PREVIEW_MAX_BYTES,
  parseCsv,
  parseJsonl,
  TAIL_PREVIEW_BYTES,
  type WorkspacePreviewKind,
  workspaceFileExtension,
} from "../_state/file-preview";

function downloadFile(path: string) {
  api
    .workspaceDownload(path)
    .catch((err) => toast.error(t("Download failed: {error}", { error: (err as Error).message })));
}

function DownloadBar({ path, extra }: { path: string; extra?: React.ReactNode }) {
  return (
    <div className="flex items-center justify-end gap-2 border-t p-3">
      {extra}
      <Button variant="outline" onClick={() => downloadFile(path)}>
        <DownloadIcon /> {t("Download")}
      </Button>
    </div>
  );
}

/** Shown in place of a preview: why there is none, and a download button. */
export function WorkspaceNoPreview({ path, message }: { path: string; message: string }) {
  return (
    <div className="flex flex-1 flex-col items-center justify-center gap-3 p-8 text-center">
      <p className="text-muted-foreground text-sm">{message}</p>
      <Button variant="outline" onClick={() => downloadFile(path)}>
        <DownloadIcon /> {t("Download file")}
      </Button>
    </div>
  );
}

function HighlightedLine({ line, kind }: { line: string; kind: WorkspacePreviewKind }) {
  if (kind === "json") return <JsonBody body={line} />;
  if (kind === "markup") return <MarkupBody body={line} />;
  return line;
}

function splitLines(content: string): string[] {
  const lines = content.replaceAll("\r\n", "\n").split("\n");
  // A final newline ends the last line; it does not start an empty one.
  if (lines.length > 1 && lines.at(-1) === "") lines.pop();
  return lines;
}

/**
 * Read-only view of a text file: markdown rendered, CSV/TSV as interactive
 * tables, JSONL/NDJSON as pretty-printed cards, anything else as source with
 * line numbers and JSON/markup highlighting.
 */
export function WorkspaceTextPreview({
  content,
  kind,
  path,
  tail,
}: {
  content: string;
  kind: WorkspacePreviewKind;
  path?: string;
  tail?: { shown: number; total: number };
}) {
  const [wrap, setWrap] = React.useState(true);
  const scrollRef = React.useRef<HTMLDivElement>(null);
  const rich = !tail && canHighlight(content);
  const atEnd = tail !== undefined;

  React.useEffect(() => {
    const el = scrollRef.current;
    if (atEnd && el) el.scrollTop = el.scrollHeight;
  }, [atEnd]);

  if (kind === "csv" && !tail) {
    return <WorkspaceCsvPreview content={content} isTsv={path ? workspaceFileExtension(path) === "tsv" : false} />;
  }

  if (isWorkspaceJsonl(path) && !tail) {
    return <WorkspaceJsonlPreview content={content} />;
  }

  if (kind === "markdown" && rich) {
    return (
      <div className="min-h-0 flex-1 overflow-auto p-4">
        <Markdown text={content} />
      </div>
    );
  }

  const wrapLabel = wrap ? t("Disable word wrap") : t("Enable word wrap");
  const whitespace = wrap ? "break-words whitespace-pre-wrap" : "whitespace-pre";
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {!rich && (
        <p className="text-muted-foreground border-b px-4 py-2 text-xs">
          {tail
            ? t("Showing the last {shown} of {total}. Download the file to see all of it.", {
                shown: formatBytes(tail.shown),
                total: formatBytes(tail.total),
              })
            : t("Large file: shown as plain text without line numbers or highlighting.")}
        </p>
      )}
      <div className="relative min-h-0 flex-1">
        <div className="absolute top-2 right-5 z-10 rounded-md border bg-background/95 p-0.5 shadow-xs">
          <Tooltip>
            <TooltipTrigger asChild>
              <Button
                type="button"
                variant="ghost"
                size="icon-xs"
                aria-label={wrapLabel}
                aria-pressed={wrap}
                onClick={() => setWrap((current) => !current)}
              >
                <WrapTextIcon />
              </Button>
            </TooltipTrigger>
            <TooltipContent side="bottom">{wrapLabel}</TooltipContent>
          </Tooltip>
        </div>
        <div ref={scrollRef} className="absolute inset-0 overflow-auto py-2 font-mono text-xs">
          {rich ? (
            splitLines(content).map((line, index) => (
              <div
                // biome-ignore lint/suspicious/noArrayIndexKey: a line of a file is identified by its line number.
                key={index}
                data-line={index + 1}
                className="grid min-w-0 grid-cols-[3rem_minmax(0,1fr)] leading-relaxed before:sticky before:left-0 before:self-stretch before:border-r before:bg-background before:px-2 before:text-right before:text-muted-foreground/60 before:content-[attr(data-line)]"
              >
                <code className={cn("min-h-[1lh] min-w-0 pr-12 pl-3 [tab-size:4]", whitespace)}>
                  <HighlightedLine line={line} kind={kind} />
                </code>
              </div>
            ))
          ) : (
            <pre className={cn("pr-12 pl-4 leading-relaxed [tab-size:4]", whitespace)}>{content}</pre>
          )}
        </div>
      </div>
    </div>
  );
}

type ImageState =
  | { status: "loading" }
  | { status: "ready"; url: string }
  | { status: "too_large" }
  | { status: "failed"; error: string };

/**
 * An image file, fetched through the authenticated download route into an
 * object URL that is revoked on unmount. Mount it with key={path} so another
 * file starts from a fresh state.
 */
export function WorkspaceImagePreview({ path, size, type }: { path: string; size: number; type: string }) {
  const tooLarge = size > IMAGE_PREVIEW_MAX_BYTES;
  const [state, setState] = React.useState<ImageState>(tooLarge ? { status: "too_large" } : { status: "loading" });

  React.useEffect(() => {
    if (tooLarge) return;
    const controller = new AbortController();
    let url = "";
    api
      .workspaceImage(path, type, IMAGE_PREVIEW_MAX_BYTES, controller.signal)
      .then((blob) => {
        if (controller.signal.aborted) return;
        if (!blob) {
          setState({ status: "too_large" });
          return;
        }
        url = URL.createObjectURL(blob);
        setState({ status: "ready", url });
      })
      .catch((err) => {
        if (!controller.signal.aborted) setState({ status: "failed", error: (err as Error).message });
      });
    return () => {
      controller.abort();
      if (url) URL.revokeObjectURL(url);
    };
  }, [path, type, tooLarge]);

  if (state.status === "loading") {
    return <div className="text-muted-foreground flex flex-1 items-center justify-center text-sm">{t("Loading…")}</div>;
  }
  if (state.status === "too_large") {
    return <WorkspaceNoPreview path={path} message={t("File too large for online preview/editing.")} />;
  }
  if (state.status === "failed") {
    return <WorkspaceNoPreview path={path} message={t("Preview failed: {error}", { error: state.error })} />;
  }
  return (
    <>
      <div className="flex min-h-0 flex-1 items-center justify-center overflow-auto bg-muted/30 p-4">
        {/* biome-ignore lint/performance/noImgElement: an object URL of a workspace file, not a static asset. */}
        <img
          src={state.url}
          alt={path.split("/").pop() ?? path}
          className="max-h-full max-w-full object-contain"
          onError={() => setState({ status: "failed", error: t("This image could not be displayed.") })}
        />
      </div>
      <DownloadBar path={path} />
    </>
  );
}

type TailState =
  | { status: "loading" }
  | { status: "ready"; text: string; shown: number }
  | { status: "none" }
  | { status: "failed"; error: string };

/**
 * The end of a text file over the server's 2 MiB read limit, fetched with a
 * Range request, so a long log can still be read where it is newest. A file
 * whose end looks binary gets the download prompt. Mount it with key={path}.
 */
export function WorkspaceTailPreview({ path, size }: { path: string; size: number }) {
  const [state, setState] = React.useState<TailState>({ status: "loading" });

  React.useEffect(() => {
    const controller = new AbortController();
    api
      .workspaceTail(path, TAIL_PREVIEW_BYTES, controller.signal)
      .then((bytes) => {
        if (controller.signal.aborted) return;
        const text = bytes && decodeTail(bytes);
        setState(text === null ? { status: "none" } : { status: "ready", text, shown: bytes?.byteLength ?? 0 });
      })
      .catch((err) => {
        if (!controller.signal.aborted) setState({ status: "failed", error: (err as Error).message });
      });
    return () => controller.abort();
  }, [path]);

  if (state.status === "loading") {
    return <div className="text-muted-foreground flex flex-1 items-center justify-center text-sm">{t("Loading…")}</div>;
  }
  if (state.status === "none") {
    return <WorkspaceNoPreview path={path} message={t("File too large for online preview/editing.")} />;
  }
  if (state.status === "failed") {
    return <WorkspaceNoPreview path={path} message={t("Preview failed: {error}", { error: state.error })} />;
  }
  return (
    <>
      <WorkspaceTextPreview content={state.text} kind="text" tail={{ shown: state.shown, total: size }} />
      <DownloadBar path={path} />
    </>
  );
}

/**
 * Interactive table view for CSV and TSV files with a quick toggle back to raw
 * source text. Caps rendered rows so huge spreadsheets stay responsive.
 */
export function WorkspaceCsvPreview({ content, isTsv = false }: { content: string; isTsv?: boolean }) {
  const [raw, setRaw] = React.useState(false);
  const parsed = React.useMemo(() => parseCsv(content, isTsv ? { delimiter: "\t" } : undefined), [content, isTsv]);

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b bg-muted/20 px-3 py-1.5 text-xs">
        <span className="text-muted-foreground">
          {t("{rows} rows · {cols} columns", { rows: parsed.rows.length, cols: parsed.totalColumns })}
        </span>
        <div className="flex items-center gap-1">
          <Button type="button" variant={raw ? "ghost" : "secondary"} size="xs" onClick={() => setRaw(false)}>
            <TableIcon className="size-3.5" /> {t("Table")}
          </Button>
          <Button type="button" variant={raw ? "secondary" : "ghost"} size="xs" onClick={() => setRaw(true)}>
            <CodeIcon className="size-3.5" /> {t("Raw")}
          </Button>
        </div>
      </div>

      {raw ? (
        <WorkspaceTextPreview content={content} kind="text" />
      ) : (
        <>
          {parsed.truncated && (
            <p className="text-muted-foreground border-b px-3 py-1.5 text-xs">
              {t("Showing first {shown} rows. Switch to Raw or download to see all rows.", {
                shown: parsed.rows.length,
              })}
            </p>
          )}
          {parsed.headers.length === 0 ? (
            <div className="text-muted-foreground flex flex-1 items-center justify-center p-8 text-sm">
              {t("Empty file")}
            </div>
          ) : (
            <div className="min-h-0 flex-1 overflow-auto">
              <table className="w-full border-collapse text-left font-mono text-xs">
                <thead className="sticky top-0 z-10 bg-muted/95 backdrop-blur-xs">
                  <tr className="border-b">
                    <th className="text-muted-foreground w-10 border-r px-2 py-1.5 text-right font-normal">#</th>
                    {Array.from({ length: parsed.totalColumns }, (_, colIdx) => (
                      <th
                        // biome-ignore lint/suspicious/noArrayIndexKey: column index identifies a CSV column.
                        key={colIdx}
                        className="max-w-[280px] truncate border-r px-2.5 py-1.5 font-semibold last:border-r-0"
                        title={parsed.headers[colIdx] ?? ""}
                      >
                        {parsed.headers[colIdx] || `Col ${colIdx + 1}`}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {parsed.rows.map((row, rowIdx) => (
                    <tr
                      // biome-ignore lint/suspicious/noArrayIndexKey: row index identifies a CSV row.
                      key={rowIdx}
                      className="border-b transition-colors hover:bg-muted/40"
                    >
                      <td className="text-muted-foreground/70 border-r px-2 py-1 text-right select-none">
                        {rowIdx + 1}
                      </td>
                      {Array.from({ length: parsed.totalColumns }, (_, colIdx) => {
                        const cell = row[colIdx] ?? "";
                        return (
                          <td
                            // biome-ignore lint/suspicious/noArrayIndexKey: column index identifies a CSV cell.
                            key={colIdx}
                            className="max-w-[320px] truncate border-r px-2.5 py-1 last:border-r-0"
                            title={cell}
                          >
                            {cell}
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  );
}

type BlobState =
  | { status: "loading" }
  | { status: "ready"; url: string }
  | { status: "too_large" }
  | { status: "failed"; error: string };

/**
 * Inline PDF preview fetched into a same-origin blob URL with a fixed
 * `application/pdf` MIME type and displayed via the browser's built-in PDF viewer.
 */
export function WorkspacePdfPreview({ path, size }: { path: string; size: number }) {
  const tooLarge = size > PDF_PREVIEW_MAX_BYTES;
  const [state, setState] = React.useState<BlobState>(tooLarge ? { status: "too_large" } : { status: "loading" });

  React.useEffect(() => {
    if (tooLarge) return;
    const controller = new AbortController();
    let url = "";
    api
      .workspaceBlob(path, "application/pdf", PDF_PREVIEW_MAX_BYTES, controller.signal)
      .then((blob) => {
        if (controller.signal.aborted) return;
        if (!blob) {
          setState({ status: "too_large" });
          return;
        }
        url = URL.createObjectURL(blob);
        setState({ status: "ready", url });
      })
      .catch((err) => {
        if (!controller.signal.aborted) setState({ status: "failed", error: (err as Error).message });
      });
    return () => {
      controller.abort();
      if (url) URL.revokeObjectURL(url);
    };
  }, [path, tooLarge]);

  if (state.status === "loading") {
    return <div className="text-muted-foreground flex flex-1 items-center justify-center text-sm">{t("Loading…")}</div>;
  }
  if (state.status === "too_large") {
    return <WorkspaceNoPreview path={path} message={t("File too large for online preview/editing.")} />;
  }
  if (state.status === "failed") {
    return <WorkspaceNoPreview path={path} message={t("Preview failed: {error}", { error: state.error })} />;
  }
  return (
    <>
      <iframe
        src={state.url}
        title={path.split("/").pop() ?? path}
        className="min-h-0 w-full flex-1 border-0 bg-muted/30"
        onError={() => setState({ status: "failed", error: t("This PDF could not be displayed.") })}
      />
      <DownloadBar
        path={path}
        extra={
          <Button
            type="button"
            variant="outline"
            onClick={() => window.open(state.url, "_blank", "noopener,noreferrer")}
          >
            <ExternalLinkIcon /> {t("Open in new tab")}
          </Button>
        }
      />
    </>
  );
}

/**
 * Inline audio or video player fetched into a blob URL with an allow-listed MIME type.
 */
export function WorkspaceMediaPreview({
  path,
  size,
  type,
  kind,
}: {
  path: string;
  size: number;
  type: string;
  kind: "video" | "audio";
}) {
  const tooLarge = size > MEDIA_PREVIEW_MAX_BYTES;
  const [state, setState] = React.useState<BlobState>(tooLarge ? { status: "too_large" } : { status: "loading" });

  React.useEffect(() => {
    if (tooLarge) return;
    const controller = new AbortController();
    let url = "";
    api
      .workspaceBlob(path, type, MEDIA_PREVIEW_MAX_BYTES, controller.signal)
      .then((blob) => {
        if (controller.signal.aborted) return;
        if (!blob) {
          setState({ status: "too_large" });
          return;
        }
        url = URL.createObjectURL(blob);
        setState({ status: "ready", url });
      })
      .catch((err) => {
        if (!controller.signal.aborted) setState({ status: "failed", error: (err as Error).message });
      });
    return () => {
      controller.abort();
      if (url) URL.revokeObjectURL(url);
    };
  }, [path, type, tooLarge]);

  if (state.status === "loading") {
    return <div className="text-muted-foreground flex flex-1 items-center justify-center text-sm">{t("Loading…")}</div>;
  }
  if (state.status === "too_large") {
    return <WorkspaceNoPreview path={path} message={t("File too large for online preview/editing.")} />;
  }
  if (state.status === "failed") {
    return <WorkspaceNoPreview path={path} message={t("Preview failed: {error}", { error: state.error })} />;
  }
  return (
    <>
      <div className="flex min-h-0 flex-1 items-center justify-center overflow-auto bg-muted/30 p-4">
        {kind === "video" ? (
          // biome-ignore lint/a11y/useMediaCaption: user-uploaded workspace artifacts do not ship caption tracks.
          <video
            controls
            src={state.url}
            className="max-h-full max-w-full rounded bg-black"
            onError={() => setState({ status: "failed", error: t("This media file could not be played.") })}
          />
        ) : (
          // biome-ignore lint/a11y/useMediaCaption: user-uploaded workspace artifacts do not ship caption tracks.
          <audio
            controls
            src={state.url}
            className="w-full max-w-md"
            onError={() => setState({ status: "failed", error: t("This media file could not be played.") })}
          />
        )}
      </div>
      <DownloadBar path={path} />
    </>
  );
}

type HexState = { status: "loading" } | { status: "ready"; bytes: Uint8Array } | { status: "failed"; error: string };

/**
 * Hex + printable-ASCII inspector for arbitrary binary files (archives,
 * executables, SQLite DBs, pcaps, etc.), fetching only the first 64 KiB.
 */
export function WorkspaceHexPreview({ path, size }: { path: string; size: number }) {
  const [state, setState] = React.useState<HexState>(
    size === 0 ? { status: "ready", bytes: new Uint8Array(0) } : { status: "loading" },
  );

  React.useEffect(() => {
    if (size === 0) return;
    const controller = new AbortController();
    api
      .workspaceHead(path, HEX_PREVIEW_BYTES, controller.signal)
      .then((bytes) => {
        if (controller.signal.aborted) return;
        if (!bytes) {
          setState({ status: "failed", error: t("Binary file; online preview/editing is not supported.") });
          return;
        }
        setState({ status: "ready", bytes });
      })
      .catch((err) => {
        if (!controller.signal.aborted) setState({ status: "failed", error: (err as Error).message });
      });
    return () => controller.abort();
  }, [path, size]);

  const rows = React.useMemo(() => (state.status === "ready" ? formatHexDump(state.bytes) : []), [state]);

  if (state.status === "loading") {
    return <div className="text-muted-foreground flex flex-1 items-center justify-center text-sm">{t("Loading…")}</div>;
  }
  if (state.status === "failed") {
    return <WorkspaceNoPreview path={path} message={t("Preview failed: {error}", { error: state.error })} />;
  }
  if (state.bytes.byteLength === 0) {
    return (
      <>
        <div className="text-muted-foreground flex flex-1 items-center justify-center p-8 text-sm">
          {t("Empty file")}
        </div>
        <DownloadBar path={path} />
      </>
    );
  }

  const partial = size > state.bytes.byteLength;
  return (
    <>
      <div className="flex min-h-0 flex-1 flex-col">
        <p className="text-muted-foreground border-b bg-muted/20 px-4 py-2 text-xs">
          {partial
            ? t("Binary file · showing first {shown} of {total} (hex view).", {
                shown: formatBytes(state.bytes.byteLength),
                total: formatBytes(size),
              })
            : t("Binary file · {total} (hex view).", { total: formatBytes(size) })}
        </p>
        <div className="min-h-0 flex-1 overflow-auto p-3 font-mono text-xs leading-relaxed">
          {rows.map((r) => (
            <div key={r.offset} className="flex gap-4 whitespace-pre hover:bg-muted/40">
              <span className="text-muted-foreground/70 select-none">{r.offset}</span>
              <span className="shrink-0">{r.hex.padEnd(48, " ")}</span>
              <span className="text-muted-foreground border-l pl-3">{r.ascii}</span>
            </div>
          ))}
        </div>
      </div>
      <DownloadBar path={path} />
    </>
  );
}

function JsonlRecordCard({ record }: { record: JsonlRecord }) {
  const lines = React.useMemo(() => splitLines(record.pretty), [record.pretty]);
  const [expanded, setExpanded] = React.useState(lines.length <= 16);
  const [copied, setCopied] = React.useState(false);

  const handleCopy = (ev: React.MouseEvent) => {
    ev.stopPropagation();
    void copyText(record.pretty).then((ok) => {
      if (!ok) return;
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    });
  };

  return (
    <div className="overflow-hidden rounded-md border bg-card">
      <div className="flex items-center justify-between gap-2 border-b bg-muted/35 px-2.5 py-1.5 text-xs">
        <button
          type="button"
          onClick={() => setExpanded((v) => !v)}
          className="flex min-w-0 flex-1 items-center gap-1.5 text-left"
        >
          {expanded ? (
            <ChevronDownIcon className="size-3.5 shrink-0 text-muted-foreground" />
          ) : (
            <ChevronRightIcon className="size-3.5 shrink-0 text-muted-foreground" />
          )}
          <Badge variant="outline" className="shrink-0 px-1.5 py-0 font-mono text-[10px]">
            #{record.line}
          </Badge>
          {record.summary ? (
            <span className="truncate font-mono text-[11px] text-foreground/90" title={record.summary}>
              {record.summary}
            </span>
          ) : (
            <span className="truncate font-mono text-[11px] text-muted-foreground">{record.raw.slice(0, 80)}</span>
          )}
        </button>
        <Button
          type="button"
          variant="ghost"
          size="xs"
          className="h-6 shrink-0 px-1.5 text-[11px]"
          onClick={handleCopy}
        >
          {copied ? <CheckIcon className="size-3 text-emerald-500" /> : <CopyIcon className="size-3" />}
          {copied ? t("Copied") : t("Copy")}
        </Button>
      </div>
      {expanded && (
        <pre className="overflow-x-auto p-2.5 font-mono text-xs leading-relaxed [tab-size:4]">
          <code>
            {lines.map((line, idx) => (
              <div
                // biome-ignore lint/suspicious/noArrayIndexKey: static line index inside formatted JSON record.
                key={idx}
                className="min-h-[1lh]"
              >
                <HighlightedLine line={line} kind={record.valid ? "json" : "text"} />
              </div>
            ))}
          </code>
        </pre>
      )}
    </div>
  );
}

/**
 * Interactive preview for newline-delimited JSON (.jsonl / .ndjson) files:
 * pretty-prints and syntax-highlights every record with 1-line summaries,
 * live keyword filtering, and a Raw source toggle.
 */
export function WorkspaceJsonlPreview({ content }: { content: string }) {
  const [raw, setRaw] = React.useState(false);
  const [filter, setFilter] = React.useState("");
  const parsed = React.useMemo(() => parseJsonl(content), [content]);

  const filtered = React.useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return parsed.records;
    return parsed.records.filter(
      (r) => r.raw.toLowerCase().includes(q) || r.summary.toLowerCase().includes(q) || `#${r.line}` === q,
    );
  }, [parsed.records, filter]);

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b bg-muted/20 px-3 py-1.5 text-xs">
        <div className="flex min-w-0 flex-1 items-center gap-2">
          <Badge variant="secondary" className="shrink-0 px-1.5 py-0 font-mono text-[10px]">
            JSONL
          </Badge>
          <span className="shrink-0 font-mono text-[11px] text-muted-foreground">
            {filtered.length} / {parsed.totalLines}
          </span>
          {!raw && (
            <div className="relative min-w-[140px] max-w-xs flex-1">
              <SearchIcon className="pointer-events-none absolute top-1/2 left-2 size-3 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={filter}
                onChange={(ev) => setFilter(ev.target.value)}
                placeholder={t("Search")}
                className="h-6 pl-6 text-xs"
              />
            </div>
          )}
        </div>
        <div className="flex items-center gap-1">
          <Button type="button" variant={raw ? "ghost" : "secondary"} size="xs" onClick={() => setRaw(false)}>
            <BracesIcon className="size-3.5" /> {t("Preview")}
          </Button>
          <Button type="button" variant={raw ? "secondary" : "ghost"} size="xs" onClick={() => setRaw(true)}>
            <CodeIcon className="size-3.5" /> {t("Raw")}
          </Button>
        </div>
      </div>

      {raw ? (
        <WorkspaceTextPreview content={content} kind="json" />
      ) : (
        <>
          {parsed.truncated && (
            <p className="border-b px-3 py-1.5 text-muted-foreground text-xs">
              {t("Showing first {shown} rows. Switch to Raw or download to see all rows.", {
                shown: parsed.records.length,
              })}
            </p>
          )}
          {filtered.length === 0 ? (
            <div className="flex flex-1 items-center justify-center p-8 text-muted-foreground text-sm">
              {parsed.totalLines === 0 ? t("Empty file") : t("No results found.")}
            </div>
          ) : (
            <div className="min-h-0 flex-1 space-y-2.5 overflow-auto p-3">
              {filtered.map((record) => (
                <JsonlRecordCard key={record.line} record={record} />
              ))}
            </div>
          )}
        </>
      )}
    </div>
  );
}
