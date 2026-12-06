"use client";

import * as React from "react";

import {
  DownloadIcon,
  FileCodeIcon,
  FileIcon,
  FileSpreadsheetIcon,
  FileTextIcon,
  FilmIcon,
  FolderIcon,
  ImageIcon,
  MusicIcon,
  Trash2Icon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatBytes } from "@/lib/format";
import type { WorkspaceEntry } from "@/lib/types";
import { cn } from "@/lib/utils";

import {
  IMAGE_PREVIEW_MAX_BYTES,
  workspaceFileExtension,
  workspaceImageType,
  workspacePreviewKind,
} from "../_state/file-preview";

/** Returns a color-coded icon for a workspace file based on its preview kind. */
export function WorkspaceFileIcon({ path, className }: { path: string; className?: string }) {
  const kind = workspacePreviewKind(path);
  switch (kind) {
    case "image":
      return <ImageIcon className={cn("text-sky-500", className)} />;
    case "pdf":
      return <FileTextIcon className={cn("text-rose-500", className)} />;
    case "spreadsheet":
    case "csv":
      return <FileSpreadsheetIcon className={cn("text-emerald-500", className)} />;
    case "document":
    case "rtf":
      return <FileTextIcon className={cn("text-blue-500", className)} />;
    case "presentation":
      return <FileTextIcon className={cn("text-orange-500", className)} />;
    case "video":
      return <FilmIcon className={cn("text-amber-500", className)} />;
    case "audio":
      return <MusicIcon className={cn("text-pink-500", className)} />;
    case "markdown":
    case "json":
    case "markup":
      return <FileCodeIcon className={cn("text-violet-500", className)} />;
    default:
      return <FileIcon className={cn("text-muted-foreground", className)} />;
  }
}

type ThumbState =
  | { status: "idle" }
  | { status: "loading" }
  | { status: "ready"; url: string }
  | { status: "fallback" };

/**
 * Lazy-loaded image thumbnail for the grid view. Fetches the image only once
 * the tile approaches the viewport, and revokes its object URL on unmount.
 */
function WorkspaceThumbnail({ path, size, type }: { path: string; size: number; type: string }) {
  const tooLarge = size > IMAGE_PREVIEW_MAX_BYTES;
  const containerRef = React.useRef<HTMLDivElement>(null);
  const [visible, setVisible] = React.useState(false);
  const [state, setState] = React.useState<ThumbState>(tooLarge ? { status: "fallback" } : { status: "idle" });

  React.useEffect(() => {
    if (tooLarge || visible) return;
    const el = containerRef.current;
    if (!el || typeof IntersectionObserver === "undefined") {
      setVisible(true);
      return;
    }
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          setVisible(true);
          observer.disconnect();
        }
      },
      { rootMargin: "200px" },
    );
    observer.observe(el);
    return () => observer.disconnect();
  }, [tooLarge, visible]);

  React.useEffect(() => {
    if (!visible || tooLarge) return;
    const controller = new AbortController();
    let url = "";
    setState({ status: "loading" });
    api
      .workspaceBlob(path, type, IMAGE_PREVIEW_MAX_BYTES, controller.signal)
      .then((blob) => {
        if (controller.signal.aborted) return;
        if (!blob) {
          setState({ status: "fallback" });
          return;
        }
        url = URL.createObjectURL(blob);
        setState({ status: "ready", url });
      })
      .catch(() => {
        if (!controller.signal.aborted) setState({ status: "fallback" });
      });
    return () => {
      controller.abort();
      if (url) URL.revokeObjectURL(url);
    };
  }, [path, type, tooLarge, visible]);

  return (
    <div
      ref={containerRef}
      className="relative flex aspect-[4/3] w-full items-center justify-center overflow-hidden bg-muted/30"
    >
      {state.status === "ready" ? (
        /* biome-ignore lint/performance/noImgElement: an object URL of a workspace file, not a static asset. */
        <img
          src={state.url}
          alt={path.split("/").pop() ?? path}
          loading="lazy"
          className="h-full w-full object-contain transition-transform duration-200 group-hover:scale-[1.03]"
          onError={() => setState({ status: "fallback" })}
        />
      ) : state.status === "loading" ? (
        <div className="h-full w-full animate-pulse bg-muted/60" />
      ) : (
        <div className="flex flex-col items-center gap-1.5">
          <ImageIcon className="size-9 text-sky-500/80" />
          <Badge variant="secondary" className="px-1.5 py-0 font-mono text-[10px] uppercase">
            {workspaceFileExtension(path) || "IMG"}
          </Badge>
        </div>
      )}
    </div>
  );
}

export function WorkspaceGrid({
  entries,
  loading,
  onNavigate,
  onOpenFile,
  onDownload,
  onDelete,
}: {
  entries: WorkspaceEntry[];
  loading: boolean;
  onNavigate: (path: string) => void;
  onOpenFile: (entry: WorkspaceEntry) => void;
  onDownload: (path: string) => void;
  onDelete: (entry: WorkspaceEntry) => void;
}) {
  if (entries.length === 0) {
    return (
      <Card>
        <CardContent className="text-muted-foreground py-12 text-center text-sm">
          {loading ? t("Loading…") : t("Empty directory")}
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-5 xl:grid-cols-6">
      {entries.map((entry) => {
        const imageType = entry.dir ? null : workspaceImageType(entry.path);
        const ext = entry.dir ? "" : workspaceFileExtension(entry.path);

        return (
          <div
            key={entry.path}
            className="group relative flex flex-col overflow-hidden rounded-lg border bg-card text-card-foreground shadow-xs transition-colors hover:border-primary/40 hover:bg-accent/20"
          >
            {/* Hover action buttons */}
            <div className="absolute top-1.5 right-1.5 z-10 flex items-center gap-0.5 rounded-md border bg-background/90 p-0.5 opacity-0 shadow-xs backdrop-blur-xs transition-opacity group-focus-within:opacity-100 group-hover:opacity-100">
              {!entry.dir && (
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  className="size-6"
                  title={t("Download")}
                  onClick={(ev) => {
                    ev.stopPropagation();
                    onDownload(entry.path);
                  }}
                >
                  <DownloadIcon className="size-3.5" />
                </Button>
              )}
              <Button
                type="button"
                variant="ghost"
                size="icon"
                className="text-destructive size-6"
                title={t("Delete")}
                onClick={(ev) => {
                  ev.stopPropagation();
                  onDelete(entry);
                }}
              >
                <Trash2Icon className="size-3.5" />
              </Button>
            </div>

            <button
              type="button"
              onClick={() => (entry.dir ? onNavigate(entry.path) : onOpenFile(entry))}
              className="flex flex-1 flex-col text-left focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-ring"
            >
              {entry.dir ? (
                <div className="flex aspect-[4/3] w-full items-center justify-center bg-blue-500/5">
                  <FolderIcon className="size-11 text-blue-500 transition-transform duration-200 group-hover:scale-105" />
                </div>
              ) : imageType ? (
                <WorkspaceThumbnail path={entry.path} size={entry.size} type={imageType} />
              ) : (
                <div className="flex aspect-[4/3] w-full flex-col items-center justify-center gap-1.5 bg-muted/25">
                  <WorkspaceFileIcon
                    path={entry.path}
                    className="size-9 transition-transform duration-200 group-hover:scale-105"
                  />
                  {ext && (
                    <Badge
                      variant="secondary"
                      className="max-w-[80%] truncate px-1.5 py-0 font-mono text-[10px] uppercase"
                    >
                      {ext}
                    </Badge>
                  )}
                </div>
              )}

              <div className="flex flex-col gap-0.5 border-t px-2.5 py-2">
                <span className="truncate font-mono text-xs font-medium" title={entry.name}>
                  {entry.name}
                </span>
                <span className="text-muted-foreground text-[11px]">
                  {entry.dir ? t("Folder") : formatBytes(entry.size)}
                </span>
              </div>
            </button>
          </div>
        );
      })}
    </div>
  );
}
