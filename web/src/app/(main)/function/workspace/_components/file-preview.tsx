"use client";

import * as React from "react";

import {
  BookOpenIcon,
  BracesIcon,
  CheckIcon,
  CodeIcon,
  CopyIcon,
  DownloadIcon,
  ImageOff,
  WrapTextIcon,
} from "lucide-react";
import ReactMarkdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";
import { toast } from "sonner";

import { sameOriginImageSrc } from "@/components/markdown";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatBytes } from "@/lib/format";
import { httpHref } from "@/lib/http-href";
import { cn, copyText } from "@/lib/utils";

import {
  canHighlight,
  decodeTail,
  IMAGE_PREVIEW_MAX_BYTES,
  TAIL_PREVIEW_BYTES,
  type WorkspacePreviewKind,
} from "../_state/file-preview";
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
