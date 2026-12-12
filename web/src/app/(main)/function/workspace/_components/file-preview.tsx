"use client";

import * as React from "react";

import { BookOpenIcon, CodeIcon, DownloadIcon, TableIcon, WrapTextIcon } from "lucide-react";
import { toast } from "sonner";

import { JsonBody, MarkupBody } from "@/components/http-code-block";
import { Markdown } from "@/components/markdown";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatBytes } from "@/lib/format";
import { cn } from "@/lib/utils";

import {
  canHighlight,
  decodeTail,
  IMAGE_PREVIEW_MAX_BYTES,
  isWorkspaceHtml,
  OFFICE_PREVIEW_MAX_BYTES,
  TAIL_PREVIEW_BYTES,
  type WorkspacePreviewKind,
  workspaceFileExtension,
} from "../_state/file-preview";
import {
  extractLegacyOfficeText,
  type OfficeDocBlock,
  type OfficeDocument,
  type OfficePresentation,
  type OfficeSpreadsheet,
  type OfficeTextRun,
  parseDocx,
  parseOds,
  parseOdt,
  parsePptx,
  parseRtf,
  parseXlsx,
} from "../_state/office-preview";

function downloadFile(path: string) {
  api
    .workspaceDownload(path)
    .catch((err) => toast.error(t("Download failed: {error}", { error: (err as Error).message })));
}

function DownloadBar({ path }: { path: string }) {
  return (
    <div className="flex justify-end border-t p-3">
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
 * Read-only view of a text file: markdown rendered, anything else as source
 * with line numbers, JSON and HTML/XML highlighted. A file past the
 * canHighlight limits is shown as one plain block so the page stays responsive.
 * With tail, content is the end of a bigger file: it is shown as one plain
 * block (its line numbers would not be the file's), scrolled to the end.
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

  if (kind === "rtf" && !tail) {
    return <WorkspaceRtfPreview content={content} />;
  }

  if (isWorkspaceHtml(path) && !tail) {
    return <WorkspaceHtmlPreview content={content} path={path ?? "document.html"} />;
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
 * Sandboxed HTML/HTM renderer (`sandbox=""` blocks all scripts, same-origin
 * access, forms, and popups) with a quick toggle to syntax-highlighted source.
 */
export function WorkspaceHtmlPreview({ content, path }: { content: string; path: string }) {
  const [raw, setRaw] = React.useState(false);

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex items-center justify-between gap-2 border-b bg-muted/20 px-3 py-1.5 text-xs">
        <Badge variant="secondary" className="px-1.5 py-0 font-mono text-[10px]">
          HTML
        </Badge>
        <div className="flex items-center gap-1">
          <Button type="button" variant={raw ? "ghost" : "secondary"} size="xs" onClick={() => setRaw(false)}>
            <BookOpenIcon className="size-3.5" /> {t("Preview")}
          </Button>
          <Button type="button" variant={raw ? "secondary" : "ghost"} size="xs" onClick={() => setRaw(true)}>
            <CodeIcon className="size-3.5" /> {t("Raw")}
          </Button>
        </div>
      </div>

      {raw ? (
        <WorkspaceTextPreview content={content} kind="markup" />
      ) : (
        <iframe
          srcDoc={content}
          sandbox=""
          title={path.split("/").pop() ?? path}
          className="min-h-0 w-full flex-1 border-0 bg-white"
        />
      )}
    </div>
  );
}

function OfficeRuns({ runs }: { runs: OfficeTextRun[] }) {
  return runs.map((run, idx) => (
    <span
      // biome-ignore lint/suspicious/noArrayIndexKey: static run order inside a parsed paragraph.
      key={idx}
      className={cn(run.bold && "font-semibold", run.italic && "italic", run.underline && "underline")}
    >
      {run.text}
    </span>
  ));
}

function OfficeDocumentBody({ doc }: { doc: OfficeDocument }) {
  if (doc.blocks.length === 0) {
    return (
      <div className="flex flex-1 items-center justify-center p-8 text-muted-foreground text-sm">
        {t("No readable text found in this document.")}
      </div>
    );
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {doc.legacyNote && (
        <p className="border-b bg-muted/20 px-4 py-2 text-muted-foreground text-xs">
          {t("Legacy Office file · extracted readable text. Download for full formatting.")}
        </p>
      )}
      <div className="min-h-0 flex-1 overflow-auto px-6 py-5">
        <article className="mx-auto max-w-3xl space-y-2.5 text-sm">
          {doc.blocks.map((block: OfficeDocBlock, idx: number) => {
            if (block.type === "heading") {
              const cls =
                block.level === 1
                  ? "mt-6 mb-3 border-b pb-2 font-bold text-2xl tracking-tight first:mt-0"
                  : block.level === 2
                    ? "mt-5 mb-2 border-b pb-1.5 font-semibold text-xl tracking-tight"
                    : block.level === 3
                      ? "mt-4 mb-1.5 font-semibold text-base"
                      : "mt-3 mb-1 font-semibold text-sm";
              return (
                // biome-ignore lint/suspicious/noArrayIndexKey: static block order in parsed document.
                <div key={idx} className={cls}>
                  {block.text}
                </div>
              );
            }
            if (block.type === "list_item") {
              return (
                // biome-ignore lint/suspicious/noArrayIndexKey: static block order in parsed document.
                <div key={idx} className="flex gap-2 pl-4 leading-relaxed">
                  <span className="select-none text-muted-foreground">•</span>
                  <span className="min-w-0 flex-1 whitespace-pre-wrap">
                    <OfficeRuns runs={block.runs} />
                  </span>
                </div>
              );
            }
            if (block.type === "table") {
              return (
                // biome-ignore lint/suspicious/noArrayIndexKey: static block order in parsed document.
                <div key={idx} className="my-3 overflow-x-auto rounded-md border">
                  <table className="w-full border-collapse text-left text-xs">
                    <tbody>
                      {block.rows.map((row, rIdx) => (
                        <tr
                          // biome-ignore lint/suspicious/noArrayIndexKey: static row index in parsed table.
                          key={rIdx}
                          className={cn("border-b last:border-b-0", rIdx === 0 && "bg-muted/60 font-semibold")}
                        >
                          {row.map((cell, cIdx) => (
                            <td
                              // biome-ignore lint/suspicious/noArrayIndexKey: static cell index in parsed table.
                              key={cIdx}
                              className="border-r px-3 py-1.5 align-top whitespace-pre-wrap last:border-r-0"
                            >
                              {cell}
                            </td>
                          ))}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              );
            }
            return (
              // biome-ignore lint/suspicious/noArrayIndexKey: static block order in parsed document.
              <p key={idx} className="whitespace-pre-wrap leading-7">
                <OfficeRuns runs={block.runs} />
              </p>
            );
          })}
        </article>
      </div>
    </div>
  );
}

/** Rich Text Format (.rtf) preview with a toggle to raw RTF source. */
export function WorkspaceRtfPreview({ content }: { content: string }) {
  const [raw, setRaw] = React.useState(false);
  const parsed = React.useMemo(() => parseRtf(content), [content]);

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex items-center justify-between gap-2 border-b bg-muted/20 px-3 py-1.5 text-xs">
        <Badge variant="secondary" className="px-1.5 py-0 font-mono text-[10px]">
          RTF
        </Badge>
        <div className="flex items-center gap-1">
          <Button type="button" variant={raw ? "ghost" : "secondary"} size="xs" onClick={() => setRaw(false)}>
            <BookOpenIcon className="size-3.5" /> {t("Preview")}
          </Button>
          <Button type="button" variant={raw ? "secondary" : "ghost"} size="xs" onClick={() => setRaw(true)}>
            <CodeIcon className="size-3.5" /> {t("Raw")}
          </Button>
        </div>
      </div>
      {raw ? <WorkspaceTextPreview content={content} kind="text" /> : <OfficeDocumentBody doc={parsed} />}
    </div>
  );
}

type SpreadsheetState =
  | { status: "loading" }
  | { status: "ready"; data: OfficeSpreadsheet }
  | { status: "too_large" }
  | { status: "failed"; error: string };

/** Interactive multi-sheet viewer for Excel (.xlsx) and LibreOffice Calc (.ods) files. */
export function WorkspaceSpreadsheetPreview({ path, size, type }: { path: string; size: number; type: string }) {
  const tooLarge = size > OFFICE_PREVIEW_MAX_BYTES;
  const [state, setState] = React.useState<SpreadsheetState>(
    tooLarge ? { status: "too_large" } : { status: "loading" },
  );
  const [sheetIdx, setSheetIdx] = React.useState(0);
  const [colWidths, setColWidths] = React.useState<Record<string, number>>({});
  const [resizingCol, setResizingCol] = React.useState<number | null>(null);

  const DEFAULT_COL_WIDTH = 160;
  const MIN_COL_WIDTH = 48;
  const MAX_COL_WIDTH = 900;

  const getColWidth = React.useCallback(
    (sIdx: number, cIdx: number) => colWidths[`${sIdx}:${cIdx}`] ?? DEFAULT_COL_WIDTH,
    [colWidths],
  );

  const startColResize = React.useCallback(
    (ev: React.PointerEvent<HTMLButtonElement>, cIdx: number) => {
      ev.preventDefault();
      ev.stopPropagation();
      const key = `${sheetIdx}:${cIdx}`;
      const startX = ev.clientX;
      const startW = colWidths[key] ?? DEFAULT_COL_WIDTH;
      setResizingCol(cIdx);

      const onMove = (m: PointerEvent) => {
        const nextW = Math.max(MIN_COL_WIDTH, Math.min(MAX_COL_WIDTH, Math.round(startW + (m.clientX - startX))));
        setColWidths((prev) => (prev[key] === nextW ? prev : { ...prev, [key]: nextW }));
      };
      const onUp = () => {
        setResizingCol(null);
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", onUp);
        window.removeEventListener("pointercancel", onUp);
      };
      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", onUp);
      window.addEventListener("pointercancel", onUp);
    },
    [sheetIdx, colWidths],
  );

  const resetColWidth = React.useCallback(
    (cIdx: number) => {
      const key = `${sheetIdx}:${cIdx}`;
      setColWidths((prev) => {
        if (!(key in prev)) return prev;
        const next = { ...prev };
        delete next[key];
        return next;
      });
    },
    [sheetIdx],
  );

  React.useEffect(() => {
    if (tooLarge) return;
    const controller = new AbortController();
    api
      .workspaceBlob(path, type, OFFICE_PREVIEW_MAX_BYTES, controller.signal)
      .then(async (blob) => {
        if (controller.signal.aborted) return;
        if (!blob) {
          setState({ status: "too_large" });
          return;
        }
        const bytes = new Uint8Array(await blob.arrayBuffer());
        const ext = workspaceFileExtension(path);
        const data = ext === "ods" ? await parseOds(bytes) : await parseXlsx(bytes);
        if (!controller.signal.aborted) {
          setSheetIdx(0);
          setState({ status: "ready", data });
        }
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          setState({ status: "failed", error: (err as Error).message || t("This document could not be displayed.") });
        }
      });
    return () => controller.abort();
  }, [path, type, tooLarge]);

  if (state.status === "loading") {
    return <div className="flex flex-1 items-center justify-center text-muted-foreground text-sm">{t("Loading…")}</div>;
  }
  if (state.status === "too_large") {
    return <WorkspaceNoPreview path={path} message={t("File too large for online preview/editing.")} />;
  }
  if (state.status === "failed") {
    return <WorkspaceNoPreview path={path} message={t("Preview failed: {error}", { error: state.error })} />;
  }

  const sheet = state.data.sheets[sheetIdx] ?? state.data.sheets[0];
  if (!sheet) {
    return (
      <>
        <div className="flex flex-1 items-center justify-center p-8 text-muted-foreground text-sm">
          {t("Empty file")}
        </div>
        <DownloadBar path={path} />
      </>
    );
  }

  const headers = sheet.rows[0] ?? [];
  const dataRows = sheet.rows.slice(1);
  return (
    <>
      <div className="flex min-h-0 flex-1 flex-col">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b bg-muted/20 px-3 py-1.5 text-xs">
          <div className="flex flex-wrap items-center gap-1">
            {state.data.sheets.map((s, idx) => (
              <Button
                // biome-ignore lint/suspicious/noArrayIndexKey: sheet tab order is fixed per workbook.
                key={`${s.name}-${idx}`}
                type="button"
                variant={idx === sheetIdx ? "secondary" : "ghost"}
                size="xs"
                onClick={() => setSheetIdx(idx)}
              >
                <TableIcon className="size-3" /> {s.name}
              </Button>
            ))}
          </div>
          <span className="text-muted-foreground">
            {t("{rows} rows · {cols} columns", { rows: dataRows.length, cols: sheet.totalColumns })}
          </span>
        </div>
        {sheet.truncated && (
          <p className="border-b px-3 py-1.5 text-muted-foreground text-xs">
            {t("Showing first {shown} rows. Switch to Raw or download to see all rows.", {
              shown: sheet.rows.length,
            })}
          </p>
        )}
        <div className={cn("min-h-0 flex-1 overflow-auto", resizingCol !== null && "select-none")}>
          <table
            className="border-collapse text-left font-mono text-xs"
            style={{
              tableLayout: "fixed",
              width: `${40 + Array.from({ length: sheet.totalColumns }, (_, i) => getColWidth(sheetIdx, i)).reduce((a, b) => a + b, 0)}px`,
            }}
          >
            <colgroup>
              <col style={{ width: "40px" }} />
              {Array.from({ length: sheet.totalColumns }, (_, colIdx) => (
                // biome-ignore lint/suspicious/noArrayIndexKey: column index identifies a spreadsheet column.
                <col key={colIdx} style={{ width: `${getColWidth(sheetIdx, colIdx)}px` }} />
              ))}
            </colgroup>
            <thead className="sticky top-0 z-10 bg-muted/95 backdrop-blur-xs">
              <tr className="border-b">
                <th className="w-10 border-r px-2 py-1.5 text-right font-normal text-muted-foreground">#</th>
                {Array.from({ length: sheet.totalColumns }, (_, colIdx) => (
                  <th
                    // biome-ignore lint/suspicious/noArrayIndexKey: column index identifies a spreadsheet column.
                    key={colIdx}
                    className="group relative border-r px-2.5 py-1.5 font-semibold last:border-r-0"
                    title={headers[colIdx] ?? ""}
                  >
                    <div className="truncate pr-1.5">{headers[colIdx] || `Col ${colIdx + 1}`}</div>
                    <button
                      type="button"
                      aria-label={`Resize column ${colIdx + 1}`}
                      onPointerDown={(ev) => startColResize(ev, colIdx)}
                      onDoubleClick={() => resetColWidth(colIdx)}
                      className={cn(
                        "absolute inset-y-0 -right-1 z-20 w-2 cursor-col-resize bg-transparent transition-colors hover:bg-primary/50",
                        resizingCol === colIdx && "bg-primary",
                      )}
                    />
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {dataRows.map((row, rowIdx) => (
                <tr
                  // biome-ignore lint/suspicious/noArrayIndexKey: row index identifies a spreadsheet row.
                  key={rowIdx}
                  className="border-b transition-colors hover:bg-muted/40"
                >
                  <td className="select-none border-r px-2 py-1 text-right text-muted-foreground/70">{rowIdx + 1}</td>
                  {Array.from({ length: sheet.totalColumns }, (_, colIdx) => {
                    const cell = row[colIdx] ?? "";
                    return (
                      <td
                        // biome-ignore lint/suspicious/noArrayIndexKey: column index identifies a spreadsheet cell.
                        key={colIdx}
                        className="truncate border-r px-2.5 py-1 last:border-r-0"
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
      </div>
      <DownloadBar path={path} />
    </>
  );
}

type DocumentState =
  | { status: "loading" }
  | { status: "ready"; doc: OfficeDocument }
  | { status: "too_large" }
  | { status: "failed"; error: string };

/** Inline viewer for Word (.docx, .doc), LibreOffice Writer (.odt), and legacy Office (.xls, .ppt) files. */
export function WorkspaceDocumentPreview({ path, size, type }: { path: string; size: number; type: string }) {
  const tooLarge = size > OFFICE_PREVIEW_MAX_BYTES;
  const [state, setState] = React.useState<DocumentState>(tooLarge ? { status: "too_large" } : { status: "loading" });

  React.useEffect(() => {
    if (tooLarge) return;
    const controller = new AbortController();
    api
      .workspaceBlob(path, type, OFFICE_PREVIEW_MAX_BYTES, controller.signal)
      .then(async (blob) => {
        if (controller.signal.aborted) return;
        if (!blob) {
          setState({ status: "too_large" });
          return;
        }
        const bytes = new Uint8Array(await blob.arrayBuffer());
        const ext = workspaceFileExtension(path);
        let doc: OfficeDocument;
        if (ext === "docx") doc = await parseDocx(bytes);
        else if (ext === "odt") doc = await parseOdt(bytes);
        else doc = extractLegacyOfficeText(bytes);
        if (!controller.signal.aborted) setState({ status: "ready", doc });
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          setState({ status: "failed", error: (err as Error).message || t("This document could not be displayed.") });
        }
      });
    return () => controller.abort();
  }, [path, type, tooLarge]);

  if (state.status === "loading") {
    return <div className="flex flex-1 items-center justify-center text-muted-foreground text-sm">{t("Loading…")}</div>;
  }
  if (state.status === "too_large") {
    return <WorkspaceNoPreview path={path} message={t("File too large for online preview/editing.")} />;
  }
  if (state.status === "failed") {
    return <WorkspaceNoPreview path={path} message={t("Preview failed: {error}", { error: state.error })} />;
  }
  return (
    <>
      <OfficeDocumentBody doc={state.doc} />
      <DownloadBar path={path} />
    </>
  );
}

type PresentationState =
  | { status: "loading" }
  | { status: "ready"; data: OfficePresentation }
  | { status: "too_large" }
  | { status: "failed"; error: string };

/** Slide-card preview for PowerPoint (.pptx) decks. */
export function WorkspacePresentationPreview({ path, size, type }: { path: string; size: number; type: string }) {
  const tooLarge = size > OFFICE_PREVIEW_MAX_BYTES;
  const [state, setState] = React.useState<PresentationState>(
    tooLarge ? { status: "too_large" } : { status: "loading" },
  );

  React.useEffect(() => {
    if (tooLarge) return;
    const controller = new AbortController();
    api
      .workspaceBlob(path, type, OFFICE_PREVIEW_MAX_BYTES, controller.signal)
      .then(async (blob) => {
        if (controller.signal.aborted) return;
        if (!blob) {
          setState({ status: "too_large" });
          return;
        }
        const bytes = new Uint8Array(await blob.arrayBuffer());
        const data = await parsePptx(bytes);
        if (!controller.signal.aborted) setState({ status: "ready", data });
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          setState({ status: "failed", error: (err as Error).message || t("This document could not be displayed.") });
        }
      });
    return () => controller.abort();
  }, [path, type, tooLarge]);

  if (state.status === "loading") {
    return <div className="flex flex-1 items-center justify-center text-muted-foreground text-sm">{t("Loading…")}</div>;
  }
  if (state.status === "too_large") {
    return <WorkspaceNoPreview path={path} message={t("File too large for online preview/editing.")} />;
  }
  if (state.status === "failed") {
    return <WorkspaceNoPreview path={path} message={t("Preview failed: {error}", { error: state.error })} />;
  }
  return (
    <>
      <div className="min-h-0 flex-1 space-y-4 overflow-auto bg-muted/20 p-5">
        {state.data.slides.length === 0 ? (
          <div className="flex flex-1 items-center justify-center p-8 text-muted-foreground text-sm">
            {t("No readable text found in this document.")}
          </div>
        ) : (
          state.data.slides.map((slide) => (
            <section key={slide.index} className="mx-auto max-w-2xl rounded-lg border bg-card p-5 shadow-xs">
              <div className="mb-2 flex items-center justify-between border-b pb-2">
                <span className="font-semibold text-base">{slide.title || t("Slide {num}", { num: slide.index })}</span>
                <Badge variant="secondary" className="font-mono text-[10px]">
                  {t("Slide {num}", { num: slide.index })}
                </Badge>
              </div>
              {slide.paragraphs.length > 0 && (
                <ul className="space-y-1.5 text-sm">
                  {slide.paragraphs.map((p, idx) => (
                    // biome-ignore lint/suspicious/noArrayIndexKey: static paragraph order inside slide.
                    <li key={idx} className="leading-relaxed text-foreground/90">
                      {p}
                    </li>
                  ))}
                </ul>
              )}
            </section>
          ))
        )}
      </div>
      <DownloadBar path={path} />
    </>
  );
}
