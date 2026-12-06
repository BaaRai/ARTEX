"use client";

import * as React from "react";

import {
  BookOpenIcon,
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
import ReactMarkdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";
import { toast } from "sonner";

import { sameOriginImageSrc } from "@/components/markdown";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatBytes } from "@/lib/format";
import { httpHref } from "@/lib/http-href";
import { cn, copyText } from "@/lib/utils";

import {
  canHighlight,
  decodeTail,
  formatHexDump,
  HEX_PREVIEW_BYTES,
  IMAGE_PREVIEW_MAX_BYTES,
  isWorkspaceHtml,
  isWorkspaceJsonl,
  type JsonlRecord,
  MEDIA_PREVIEW_MAX_BYTES,
  OFFICE_PREVIEW_MAX_BYTES,
  PDF_PREVIEW_MAX_BYTES,
  parseCsv,
  parseJsonl,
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
import {
  detectSyntaxLanguage,
  SYNTAX_TOKEN_CLASSES,
  type SyntaxLanguage,
  syntaxLanguageFromFence,
  syntaxLanguageLabel,
  tokenizeLine,
  tryPrettyJson,
} from "../_state/syntax-highlight";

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

function HighlightedLine({ line, lang }: { line: string; lang: SyntaxLanguage }) {
  if (lang === "plain" || !line) return line;
  const tokens = tokenizeLine(line, lang);
  return tokens.map((tok, idx) =>
    tok.kind === "plain" ? (
      tok.text
    ) : (
      // biome-ignore lint/suspicious/noArrayIndexKey: token order within a static line is fixed.
      <span key={idx} className={SYNTAX_TOKEN_CLASSES[tok.kind]}>
        {tok.text}
      </span>
    ),
  );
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
  const [prettyJson, setPrettyJson] = React.useState(true);
  const scrollRef = React.useRef<HTMLDivElement>(null);

  const lang = React.useMemo<SyntaxLanguage>(() => {
    const detected = detectSyntaxLanguage(path);
    if (detected !== "plain") return detected;
    if (kind === "json") return "json";
    if (kind === "markup") return "html";
    return "plain";
  }, [path, kind]);

  const formattedJson = React.useMemo(() => {
    if (tail || lang !== "json" || !canHighlight(content)) return null;
    const pretty = tryPrettyJson(content);
    return pretty && pretty !== content.trim() ? pretty : null;
  }, [content, lang, tail]);

  const displayContent = prettyJson && formattedJson ? formattedJson : content;
  const rich = !tail && canHighlight(displayContent);
  const atEnd = tail !== undefined;
  const langLabel = syntaxLanguageLabel(lang);

  React.useEffect(() => {
    const el = scrollRef.current;
    if (atEnd && el) el.scrollTop = el.scrollHeight;
  }, [atEnd]);

  if (kind === "csv" && !tail) {
    return <WorkspaceCsvPreview content={content} isTsv={path ? workspaceFileExtension(path) === "tsv" : false} />;
  }

  if (kind === "rtf" && !tail) {
    return <WorkspaceRtfPreview content={content} />;
  }

  if (isWorkspaceHtml(path) && !tail) {
    return <WorkspaceHtmlPreview content={content} path={path ?? "document.html"} />;
  }

  if (isWorkspaceJsonl(path) && !tail) {
    return <WorkspaceJsonlPreview content={content} />;
  }

  if (kind === "markdown" && rich) {
    return <WorkspaceMarkdownPreview content={content} />;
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
        <div className="absolute top-2 right-5 z-10 flex items-center gap-1 rounded-md border bg-background/95 p-0.5 shadow-xs">
          {langLabel && (
            <Badge variant="secondary" className="px-1.5 py-0 font-mono text-[10px]">
              {langLabel}
            </Badge>
          )}
          {formattedJson && (
            <Tooltip>
              <TooltipTrigger asChild>
                <Button
                  type="button"
                  variant={prettyJson ? "secondary" : "ghost"}
                  size="icon-xs"
                  aria-label={t("Format JSON")}
                  aria-pressed={prettyJson}
                  onClick={() => setPrettyJson((current) => !current)}
                >
                  <BracesIcon />
                </Button>
              </TooltipTrigger>
              <TooltipContent side="bottom">{t("Format JSON")}</TooltipContent>
            </Tooltip>
          )}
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
            splitLines(displayContent).map((line, index) => (
              <div
                // biome-ignore lint/suspicious/noArrayIndexKey: a line of a file is identified by its line number.
                key={index}
                data-line={index + 1}
                className="grid min-w-0 grid-cols-[3rem_minmax(0,1fr)] leading-relaxed before:sticky before:left-0 before:self-stretch before:border-r before:bg-background before:px-2 before:text-right before:text-muted-foreground/60 before:content-[attr(data-line)]"
              >
                <code className={cn("min-h-[1lh] min-w-0 pr-12 pl-3 [tab-size:4]", whitespace)}>
                  <HighlightedLine line={line} lang={lang} />
                </code>
              </div>
            ))
          ) : (
            <pre className={cn("pr-12 pl-4 leading-relaxed [tab-size:4]", whitespace)}>{displayContent}</pre>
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

function MarkdownCodeBlock({ code, language }: { code: string; language: string }) {
  const [copied, setCopied] = React.useState(false);
  const lang = syntaxLanguageFromFence(language);
  const label = syntaxLanguageLabel(lang) || language.replace(/^language-/, "");
  const lines = React.useMemo(() => splitLines(code), [code]);

  const handleCopy = () => {
    void copyText(code).then((ok) => {
      if (!ok) return;
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    });
  };

  return (
    <div className="my-3 overflow-hidden rounded-lg border bg-muted/40">
      <div className="flex items-center justify-between border-b bg-muted/60 px-3 py-1.5 text-xs">
        <span className="font-mono text-[11px] text-muted-foreground">{label || "code"}</span>
        <Button type="button" variant="ghost" size="xs" className="h-6 px-2 text-[11px]" onClick={handleCopy}>
          {copied ? <CheckIcon className="size-3 text-emerald-500" /> : <CopyIcon className="size-3" />}
          {copied ? t("Copied") : t("Copy")}
        </Button>
      </div>
      <pre className="overflow-x-auto p-3 font-mono text-xs leading-relaxed [tab-size:4]">
        <code>
          {lines.map((line, index) => (
            <div
              // biome-ignore lint/suspicious/noArrayIndexKey: static line index inside a code block.
              key={index}
              className="min-h-[1lh]"
            >
              <HighlightedLine line={line} lang={lang} />
            </div>
          ))}
        </code>
      </pre>
    </div>
  );
}

const markdownComponents: Components = {
  h1: ({ node, ...p }) => (
    <h1 className="mt-6 mb-3 border-b pb-2 font-bold text-2xl tracking-tight first:mt-0" {...p} />
  ),
  h2: ({ node, ...p }) => <h2 className="mt-5 mb-2.5 border-b pb-1.5 font-semibold text-xl tracking-tight" {...p} />,
  h3: ({ node, ...p }) => <h3 className="mt-4 mb-2 font-semibold text-base" {...p} />,
  h4: ({ node, ...p }) => <h4 className="mt-3 mb-1.5 font-semibold text-sm text-foreground/90" {...p} />,
  p: ({ node, ...p }) => <p className="my-2.5 leading-7" {...p} />,
  ul: ({ node, ...p }) => <ul className="my-2.5 list-disc space-y-1 pl-6" {...p} />,
  ol: ({ node, ...p }) => <ol className="my-2.5 list-decimal space-y-1 pl-6" {...p} />,
  li: ({ node, ...p }) => <li className="leading-relaxed" {...p} />,
  strong: ({ node, ...p }) => <strong className="font-semibold text-foreground" {...p} />,
  a: ({ node, ...p }) => (
    <a
      className="font-medium text-primary underline underline-offset-4 hover:opacity-80"
      target="_blank"
      rel="noreferrer"
      {...p}
    />
  ),
  hr: () => <hr className="my-5 border-border" />,
  blockquote: ({ node, ...p }) => (
    <blockquote
      className="my-3 rounded-r-md border-primary/40 border-l-4 bg-muted/40 px-4 py-2 text-muted-foreground italic"
      {...p}
    />
  ),
  pre: ({ node, children }) => {
    const child = React.Children.only(children);
    if (React.isValidElement<{ className?: string; children?: React.ReactNode }>(child)) {
      const cls = child.props.className ?? "";
      const raw = typeof child.props.children === "string" ? child.props.children : String(child.props.children ?? "");
      return <MarkdownCodeBlock code={raw} language={cls} />;
    }
    return <pre className="my-3 overflow-auto rounded-lg border bg-muted/40 p-3 font-mono text-xs">{children}</pre>;
  },
  code: ({ node, className, children, ...rest }) => (
    <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[0.85em] text-foreground" {...rest}>
      {children}
    </code>
  ),
  table: ({ node, ...p }) => (
    <div className="my-3 overflow-x-auto rounded-md border">
      <table className="w-full border-collapse text-left text-xs" {...p} />
    </div>
  ),
  thead: ({ node, ...p }) => <thead className="bg-muted/60" {...p} />,
  tr: ({ node, ...p }) => <tr className="border-b last:border-b-0 hover:bg-muted/30" {...p} />,
  th: ({ node, ...p }) => <th className="border-r px-3 py-2 font-semibold last:border-r-0" {...p} />,
  td: ({ node, ...p }) => <td className="border-r px-3 py-2 align-top last:border-r-0" {...p} />,
  img: ({ node, src, alt, ...p }) => {
    const raw = typeof src === "string" ? src : undefined;
    const safe = sameOriginImageSrc(raw, typeof window === "undefined" ? undefined : window.location.origin);
    if (safe) {
      // biome-ignore lint/performance/noImgElement: same-origin API content, not a static asset next/image could optimize.
      return <img {...p} src={safe} alt={alt} className="my-3 max-w-full rounded-md border" />;
    }
    const href = httpHref(raw);
    const label = (
      <>
        <ImageOff className="mr-1 inline size-3.5 align-text-bottom" aria-hidden="true" />
        {alt}
        {alt && raw ? " " : null}
        {raw ? <span className="break-all font-mono text-xs">{raw}</span> : null}
      </>
    );
    return href ? (
      <a className="text-primary underline underline-offset-2" href={href} target="_blank" rel="noreferrer">
        {label}
      </a>
    ) : (
      <span className="text-muted-foreground">{label}</span>
    );
  },
};

/**
 * Rich document preview for Markdown files: GitHub-style typography, GFM
 * tables, syntax-highlighted fenced code blocks with copy buttons, and a
 * toggle to switch to raw Markdown source.
 */
export function WorkspaceMarkdownPreview({ content }: { content: string }) {
  const [raw, setRaw] = React.useState(false);

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex items-center justify-between gap-2 border-b bg-muted/20 px-3 py-1.5 text-xs">
        <Badge variant="secondary" className="px-1.5 py-0 font-mono text-[10px]">
          Markdown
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
        <WorkspaceTextPreview content={content} kind="text" />
      ) : (
        <div className="min-h-0 flex-1 overflow-auto px-6 py-5">
          <article className="mx-auto max-w-3xl text-sm">
            <ReactMarkdown remarkPlugins={[remarkGfm]} components={markdownComponents}>
              {content}
            </ReactMarkdown>
          </article>
        </div>
      )}
    </div>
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
                <HighlightedLine line={line} lang={record.valid ? "json" : "plain"} />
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
        <div className="min-h-0 flex-1 overflow-auto">
          <table className="w-full border-collapse text-left font-mono text-xs">
            <thead className="sticky top-0 z-10 bg-muted/95 backdrop-blur-xs">
              <tr className="border-b">
                <th className="w-10 border-r px-2 py-1.5 text-right font-normal text-muted-foreground">#</th>
                {Array.from({ length: sheet.totalColumns }, (_, colIdx) => (
                  <th
                    // biome-ignore lint/suspicious/noArrayIndexKey: column index identifies a spreadsheet column.
                    key={colIdx}
                    className="max-w-[280px] truncate border-r px-2.5 py-1.5 font-semibold last:border-r-0"
                    title={headers[colIdx] ?? ""}
                  >
                    {headers[colIdx] || `Col ${colIdx + 1}`}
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
