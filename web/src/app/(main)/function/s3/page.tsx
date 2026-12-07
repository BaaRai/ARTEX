"use client";

import * as React from "react";

import {
  ArrowDownIcon,
  ArrowUpIcon,
  CloudIcon,
  DownloadIcon,
  ExternalLinkIcon,
  FileCodeIcon,
  FileIcon,
  FileTextIcon,
  FilmIcon,
  FolderIcon,
  ImageIcon,
  LayoutGridIcon,
  ListIcon,
  LockIcon,
  Maximize2Icon,
  Minimize2Icon,
  MusicIcon,
  RefreshCwIcon,
  Settings2Icon,
  Trash2Icon,
  UploadIcon,
} from "lucide-react";
import { toast } from "sonner";

import { StorageBulkBar, StorageBulkDeleteDialog, StorageTransferDialog } from "@/components/storage-bulk-dialogs";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { SortableHead } from "@/components/ui/sortable-head";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useQueryState } from "@/hooks/use-query-state";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatBytes, formatShortDateTime } from "@/lib/format";
import { useStoredSortPreference } from "@/lib/sort-preference";
import type { S3StorageConfig, WorkspaceEntry, WorkspaceFile } from "@/lib/types";
import { cn } from "@/lib/utils";

import { WorkspaceTextPreview } from "../workspace/_components/file-preview";
import {
  decodeTail,
  IMAGE_PREVIEW_MAX_BYTES,
  TAIL_PREVIEW_BYTES,
  workspaceImageType,
  workspacePreviewKind,
} from "../workspace/_state/file-preview";
import { EMPTY_S3_CONFIG, S3ConfigDialog } from "./_components/s3-config-dialog";

type SortField = "name" | "size" | "mtime";
const SORT_FIELDS = ["name", "size", "mtime"] as const;
const SORT_STORAGE_KEY = "artex:s3:sort";
const VIEW_MODE_STORAGE_KEY = "artex:s3:viewMode";
const SHEET_WIDTH_STORAGE_KEY = "artex:s3:sheetWidth";
const DEFAULT_SHEET_WIDTH = 768;
const MIN_SHEET_WIDTH = 420;
const VISIBLE_BATCH_SIZE = 150;
const PDF_MAX_BYTES = 50 * 1024 * 1024;
const MEDIA_MAX_BYTES = 100 * 1024 * 1024;
const HEX_PREVIEW_BYTES = 64 * 1024;

const PDF_EXTS = new Set(["pdf"]);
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
]);

function extOf(path: string): string {
  const name = path.slice(path.lastIndexOf("/") + 1);
  const dot = name.lastIndexOf(".");
  return dot > 0 ? name.slice(dot + 1).toLowerCase() : "";
}

function s3BinaryPreview(path: string): { kind: "image" | "pdf" | "video" | "audio"; type: string } | null {
  const img = workspaceImageType(path);
  if (img) return { kind: "image", type: img };
  const ext = extOf(path);
  if (PDF_EXTS.has(ext)) return { kind: "pdf", type: "application/pdf" };
  const vid = VIDEO_TYPES.get(ext);
  if (vid) return { kind: "video", type: vid };
  const aud = AUDIO_TYPES.get(ext);
  if (aud) return { kind: "audio", type: aud };
  return null;
}

function formatHexLines(bytes: Uint8Array): { offset: string; hex: string; ascii: string }[] {
  const rows: { offset: string; hex: string; ascii: string }[] = [];
  for (let off = 0; off < bytes.length; off += 16) {
    const slice = bytes.subarray(off, Math.min(off + 16, bytes.length));
    const hexParts: string[] = [];
    let ascii = "";
    for (let i = 0; i < slice.length; i++) {
      const b = slice[i];
      hexParts.push(b.toString(16).padStart(2, "0"));
      ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
    }
    rows.push({
      offset: off.toString(16).padStart(8, "0"),
      hex: hexParts.join(" "),
      ascii,
    });
  }
  return rows;
}

function sortEntries(entries: WorkspaceEntry[], field: SortField, dir: "asc" | "desc"): WorkspaceEntry[] {
  const factor = dir === "asc" ? 1 : -1;
  return [...entries].sort((a, b) => {
    if (a.dir !== b.dir) return a.dir ? -1 : 1;
    let cmp = 0;
    if (field === "size") cmp = (a.size ?? 0) - (b.size ?? 0);
    else if (field === "mtime") cmp = (a.mtime ?? 0) - (b.mtime ?? 0);
    else cmp = a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" });
    if (cmp !== 0) return cmp * factor;
    return a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" });
  });
}

function S3FileIcon({ path, className }: { path: string; className?: string }) {
  const bin = s3BinaryPreview(path);
  if (bin?.kind === "image") return <ImageIcon className={cn("text-sky-500", className)} />;
  if (bin?.kind === "pdf") return <FileTextIcon className={cn("text-rose-500", className)} />;
  if (bin?.kind === "video") return <FilmIcon className={cn("text-amber-500", className)} />;
  if (bin?.kind === "audio") return <MusicIcon className={cn("text-pink-500", className)} />;
  const kind = workspacePreviewKind(path);
  if (kind === "markdown" || kind === "json" || kind === "markup") {
    return <FileCodeIcon className={cn("text-violet-500", className)} />;
  }
  return <FileIcon className={cn("text-muted-foreground", className)} />;
}

function S3BlobPreview({
  path,
  size,
  kind,
  type,
}: {
  path: string;
  size: number;
  kind: "image" | "pdf" | "video" | "audio";
  type: string;
}) {
  const maxBytes = kind === "image" ? IMAGE_PREVIEW_MAX_BYTES : kind === "pdf" ? PDF_MAX_BYTES : MEDIA_MAX_BYTES;
  const tooLarge = size > maxBytes;
  const [url, setUrl] = React.useState<string | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(!tooLarge);

  React.useEffect(() => {
    if (tooLarge) return;
    const controller = new AbortController();
    let objUrl = "";
    setLoading(true);
    setError(null);
    api
      .s3Blob(path, type, maxBytes, controller.signal)
      .then((blob) => {
        if (controller.signal.aborted) return;
        if (!blob) {
          setError(t("File exceeds inline preview size limit ({max}).", { max: formatBytes(maxBytes) }));
          return;
        }
        objUrl = URL.createObjectURL(blob);
        setUrl(objUrl);
      })
      .catch((err) => {
        if (!controller.signal.aborted) setError((err as Error).message);
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => {
      controller.abort();
      if (objUrl) URL.revokeObjectURL(objUrl);
    };
  }, [path, type, maxBytes, tooLarge]);

  if (tooLarge || error) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-8 text-center">
        <p className="text-muted-foreground text-sm">
          {error ?? t("File exceeds inline preview size limit ({max}).", { max: formatBytes(maxBytes) })}
        </p>
        <Button variant="outline" onClick={() => void api.s3Download(path)}>
          <DownloadIcon /> {t("Download file")}
        </Button>
      </div>
    );
  }
  if (loading || !url) {
    return <div className="flex flex-1 items-center justify-center text-muted-foreground text-sm">{t("Loading…")}</div>;
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex min-h-0 flex-1 items-center justify-center overflow-auto bg-muted/20 p-3">
        {kind === "image" && (
          /* biome-ignore lint/performance/noImgElement: object URL from authenticated S3 download. */
          <img src={url} alt={path} className="max-h-full max-w-full rounded object-contain" />
        )}
        {kind === "pdf" && <iframe src={url} title={path} className="h-full w-full rounded border bg-white" />}
        {kind === "video" && (
          /* biome-ignore lint/a11y/useMediaCaption: arbitrary user video preview. */
          <video src={url} controls className="max-h-full max-w-full rounded bg-black" />
        )}
        {kind === "audio" && (
          /* biome-ignore lint/a11y/useMediaCaption: arbitrary user audio preview. */
          <audio src={url} controls className="w-full max-w-md" />
        )}
      </div>
      <div className="flex items-center justify-end gap-2 border-t p-3">
        {kind === "pdf" && (
          <Button variant="outline" asChild>
            <a href={url} target="_blank" rel="noopener noreferrer">
              <ExternalLinkIcon /> {t("Open in new tab")}
            </a>
          </Button>
        )}
        <Button variant="outline" onClick={() => void api.s3Download(path)}>
          <DownloadIcon /> {t("Download")}
        </Button>
      </div>
    </div>
  );
}

function S3TailPreview({ path, size }: { path: string; size: number }) {
  const [content, setContent] = React.useState<string | null>(null);
  const [binary, setBinary] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  React.useEffect(() => {
    const controller = new AbortController();
    api
      .s3Tail(path, TAIL_PREVIEW_BYTES, controller.signal)
      .then((bytes) => {
        if (controller.signal.aborted) return;
        if (!bytes) {
          setBinary(true);
          return;
        }
        const decoded = decodeTail(bytes);
        if (decoded === null) setBinary(true);
        else setContent(decoded);
      })
      .catch((err) => {
        if (!controller.signal.aborted) setError((err as Error).message);
      });
    return () => controller.abort();
  }, [path]);

  if (binary) return <S3HexPreview path={path} size={size} />;
  if (error) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-8 text-center">
        <p className="text-muted-foreground text-sm">{error}</p>
        <Button variant="outline" onClick={() => void api.s3Download(path)}>
          <DownloadIcon /> {t("Download file")}
        </Button>
      </div>
    );
  }
  if (content === null) {
    return <div className="flex flex-1 items-center justify-center text-muted-foreground text-sm">{t("Loading…")}</div>;
  }
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <WorkspaceTextPreview
        content={content}
        kind={workspacePreviewKind(path)}
        tail={{ shown: Math.min(size, TAIL_PREVIEW_BYTES), total: size }}
      />
      <div className="flex justify-end border-t p-3">
        <Button variant="outline" onClick={() => void api.s3Download(path)}>
          <DownloadIcon /> {t("Download")}
        </Button>
      </div>
    </div>
  );
}

function S3HexPreview({ path, size }: { path: string; size: number }) {
  const [bytes, setBytes] = React.useState<Uint8Array | null>(null);
  const [error, setError] = React.useState<string | null>(null);

  React.useEffect(() => {
    const controller = new AbortController();
    api
      .s3Head(path, HEX_PREVIEW_BYTES, controller.signal)
      .then((b) => {
        if (!controller.signal.aborted) setBytes(b ?? new Uint8Array(0));
      })
      .catch((err) => {
        if (!controller.signal.aborted) setError((err as Error).message);
      });
    return () => controller.abort();
  }, [path]);

  const rows = React.useMemo(() => (bytes ? formatHexLines(bytes) : []), [bytes]);

  if (error) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-8 text-center">
        <p className="text-muted-foreground text-sm">{error}</p>
        <Button variant="outline" onClick={() => void api.s3Download(path)}>
          <DownloadIcon /> {t("Download file")}
        </Button>
      </div>
    );
  }
  if (!bytes) {
    return <div className="flex flex-1 items-center justify-center text-muted-foreground text-sm">{t("Loading…")}</div>;
  }
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="border-b bg-muted/20 px-4 py-2 font-mono text-muted-foreground text-xs">
        {size > bytes.length ? `${formatBytes(bytes.length)} / ${formatBytes(size)}` : formatBytes(size)}
      </div>
      <div className="min-h-0 flex-1 overflow-auto p-3 font-mono text-xs leading-relaxed">
        {rows.map((row) => (
          <div key={row.offset} className="grid grid-cols-[5.5rem_1fr_11rem] gap-3 whitespace-pre">
            <span className="text-muted-foreground/70">{row.offset}</span>
            <span>{row.hex}</span>
            <span className="text-muted-foreground">{row.ascii}</span>
          </div>
        ))}
      </div>
      <div className="flex justify-end border-t p-3">
        <Button variant="outline" onClick={() => void api.s3Download(path)}>
          <DownloadIcon /> {t("Download")}
        </Button>
      </div>
    </div>
  );
}

function S3GridThumbnail({ path, size, type }: { path: string; size: number; type: string }) {
  const tooLarge = size > IMAGE_PREVIEW_MAX_BYTES;
  const ref = React.useRef<HTMLDivElement>(null);
  const [visible, setVisible] = React.useState(false);
  const [url, setUrl] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (tooLarge || visible) return;
    const el = ref.current;
    if (!el || typeof IntersectionObserver === "undefined") {
      setVisible(true);
      return;
    }
    const obs = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          setVisible(true);
          obs.disconnect();
        }
      },
      { rootMargin: "200px" },
    );
    obs.observe(el);
    return () => obs.disconnect();
  }, [tooLarge, visible]);

  React.useEffect(() => {
    if (!visible || tooLarge) return;
    const controller = new AbortController();
    let objUrl = "";
    api
      .s3Blob(path, type, IMAGE_PREVIEW_MAX_BYTES, controller.signal)
      .then((blob) => {
        if (!controller.signal.aborted && blob) {
          objUrl = URL.createObjectURL(blob);
          setUrl(objUrl);
        }
      })
      .catch(() => undefined);
    return () => {
      controller.abort();
      if (objUrl) URL.revokeObjectURL(objUrl);
    };
  }, [path, type, tooLarge, visible]);

  return (
    <div
      ref={ref}
      className="relative flex aspect-[4/3] w-full items-center justify-center overflow-hidden bg-muted/30"
    >
      {url ? (
        /* biome-ignore lint/performance/noImgElement: object URL from authenticated S3 download. */
        <img src={url} alt={path} loading="lazy" className="h-full w-full object-contain" />
      ) : (
        <ImageIcon className="size-9 text-sky-500/80" />
      )}
    </div>
  );
}

export default function S3StoragePage() {
  const [urlPath, setUrlPath] = useQueryState("path", "");
  const path = urlPath;
  const currentPathRef = React.useRef(path);
  const scrollPositionsRef = React.useRef<Map<string, number>>(new Map());
  const visibleCountsRef = React.useRef<Map<string, number>>(new Map());
  const pendingScrollRestoreRef = React.useRef<string | null>(null);

  const [configured, setConfigured] = React.useState<boolean | null>(null);
  const [config, setConfig] = React.useState<S3StorageConfig>(EMPTY_S3_CONFIG);
  const [configOpen, setConfigOpen] = React.useState(false);

  const [items, setItems] = React.useState<WorkspaceEntry[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [viewMode, setViewModeState] = React.useState<"list" | "grid">("list");
  const [visibleCount, setVisibleCount] = React.useState(VISIBLE_BATCH_SIZE);
  const [openFileState, setOpenFileState] = React.useState<WorkspaceFile | null>(null);
  const [sheetExpanded, setSheetExpanded] = React.useState(false);
  const [sheetWidth, setSheetWidth] = React.useState(DEFAULT_SHEET_WIDTH);
  const [resizing, setResizing] = React.useState(false);
  const loadMoreRef = React.useRef<HTMLDivElement>(null);
  const uploadRef = React.useRef<HTMLInputElement>(null);

  const [sortPref, setSortPref] = useStoredSortPreference<SortField>(SORT_STORAGE_KEY, SORT_FIELDS, "name", "asc");
  const handleSort = React.useCallback(
    (field: SortField) => {
      setSortPref((cur) => {
        if (cur.field === field) return { field, direction: cur.direction === "asc" ? "desc" : "asc" };
        return { field, direction: field === "name" ? "asc" : "desc" };
      });
    },
    [setSortPref],
  );

  React.useEffect(() => {
    try {
      const savedMode = window.localStorage.getItem(VIEW_MODE_STORAGE_KEY);
      if (savedMode === "grid" || savedMode === "list") setViewModeState(savedMode);
      const savedWidth = Number(window.localStorage.getItem(SHEET_WIDTH_STORAGE_KEY));
      if (Number.isFinite(savedWidth) && savedWidth >= MIN_SHEET_WIDTH) {
        setSheetWidth(Math.min(savedWidth, Math.max(MIN_SHEET_WIDTH, window.innerWidth - 48)));
      }
    } catch {
      // Ignore storage errors.
    }
  }, []);

  React.useEffect(() => {
    currentPathRef.current = path;
    pendingScrollRestoreRef.current = path;
    setVisibleCount(visibleCountsRef.current.get(path) ?? VISIBLE_BATCH_SIZE);
    setSelectedPaths(new Set());
  }, [path]);

  React.useEffect(() => {
    const onScroll = () => scrollPositionsRef.current.set(currentPathRef.current, window.scrollY);
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  const loadConfig = React.useCallback(() => {
    api
      .s3GetConfig()
      .then((res) => {
        setConfig(res.config);
        setConfigured(res.configured);
      })
      .catch((err) => {
        setConfigured(false);
        toast.error((err as Error).message);
      });
  }, []);

  React.useEffect(() => {
    loadConfig();
  }, [loadConfig]);

  const loadSeq = React.useRef(0);
  const loadDir = React.useCallback((p: string) => {
    const seq = ++loadSeq.current;
    setLoading(true);
    api
      .s3List(p)
      .then((res) => {
        if (seq === loadSeq.current) setItems(res.entries);
      })
      .catch((err) => toast.error(t("Failed to read directory: {error}", { error: (err as Error).message })))
      .finally(() => {
        if (seq === loadSeq.current) setLoading(false);
      });
  }, []);

  React.useEffect(() => {
    if (configured) loadDir(path);
    else setItems([]);
  }, [configured, path, loadDir]);

  React.useEffect(() => {
    if (loading || pendingScrollRestoreRef.current !== path) return;
    pendingScrollRestoreRef.current = null;
    const saved = scrollPositionsRef.current.get(path) ?? 0;
    const frame = window.requestAnimationFrame(() => window.scrollTo({ top: saved, behavior: "instant" }));
    return () => window.cancelAnimationFrame(frame);
  }, [loading, path]);

  const navigateTo = React.useCallback(
    (nextPath: string) => {
      scrollPositionsRef.current.set(currentPathRef.current, window.scrollY);
      pendingScrollRestoreRef.current = nextPath;
      setUrlPath(nextPath);
    },
    [setUrlPath],
  );

  const setViewMode = React.useCallback((next: "list" | "grid") => {
    setViewModeState(next);
    try {
      window.localStorage.setItem(VIEW_MODE_STORAGE_KEY, next);
    } catch {
      // Ignore storage errors.
    }
  }, []);

  const [selectedPaths, setSelectedPaths] = React.useState<Set<string>>(() => new Set());
  const [transferOpen, setTransferOpen] = React.useState(false);
  const [deleteOpen, setDeleteOpen] = React.useState(false);
  const [bulkBusy, setBulkBusy] = React.useState(false);

  const entries = React.useMemo(
    () => sortEntries(items, sortPref.field, sortPref.direction),
    [items, sortPref.field, sortPref.direction],
  );
  const visibleEntries = React.useMemo(() => entries.slice(0, visibleCount), [entries, visibleCount]);
  const hasMore = visibleCount < entries.length;

  const selectedEntries = React.useMemo(
    () => entries.filter((e) => selectedPaths.has(e.path)),
    [entries, selectedPaths],
  );
  const allSelected = visibleEntries.length > 0 && visibleEntries.every((e) => selectedPaths.has(e.path));
  const someSelected = !allSelected && visibleEntries.some((e) => selectedPaths.has(e.path));

  const toggleSelect = React.useCallback((entryPath: string) => {
    setSelectedPaths((prev) => {
      const next = new Set(prev);
      if (next.has(entryPath)) next.delete(entryPath);
      else next.add(entryPath);
      return next;
    });
  }, []);

  const toggleSelectAll = React.useCallback(() => {
    setSelectedPaths((prev) => {
      if (visibleEntries.length > 0 && visibleEntries.every((e) => prev.has(e.path))) {
        return new Set();
      }
      return new Set(visibleEntries.map((e) => e.path));
    });
  }, [visibleEntries]);

  const handleBulkTransfer = React.useCallback(
    async (destDir: string) => {
      if (selectedEntries.length === 0) return;
      setBulkBusy(true);
      try {
        const res = await api.s3TransferToWorkspace(
          selectedEntries.map((e) => ({ path: e.path, dir: e.dir })),
          destDir,
        );
        if (res.errors && res.errors.length > 0) {
          toast.warning(
            t("Transferred {count} file(s) ({size}) with {errors} error(s).", {
              count: res.files_transferred,
              size: formatBytes(res.bytes_transferred),
              errors: res.errors.length,
            }),
          );
        } else {
          toast.success(
            t("Downloaded {count} file(s) ({size}) to Workspace.", {
              count: res.files_transferred,
              size: formatBytes(res.bytes_transferred),
            }),
          );
        }
        setSelectedPaths(new Set());
        setTransferOpen(false);
      } catch (err) {
        toast.error(t("Transfer failed: {error}", { error: (err as Error).message }));
      } finally {
        setBulkBusy(false);
      }
    },
    [selectedEntries],
  );

  const handleBulkDownload = React.useCallback(async () => {
    const files = selectedEntries.filter((e) => !e.dir);
    if (files.length === 0) return;
    setBulkBusy(true);
    try {
      for (const f of files) {
        await api.s3Download(f.path);
      }
    } catch (err) {
      toast.error(t("Download failed: {error}", { error: (err as Error).message }));
    } finally {
      setBulkBusy(false);
    }
  }, [selectedEntries]);

  const handleBulkDownloadZip = React.useCallback(async () => {
    if (selectedEntries.length === 0) return;
    setBulkBusy(true);
    try {
      await api.s3DownloadZip(selectedEntries.map((e) => ({ path: e.path, dir: e.dir })));
    } catch (err) {
      toast.error(t("Download failed: {error}", { error: (err as Error).message }));
    } finally {
      setBulkBusy(false);
    }
  }, [selectedEntries]);

  const handleBulkDelete = React.useCallback(async () => {
    if (selectedEntries.length === 0) return;
    setBulkBusy(true);
    let deleted = 0;
    let failed = 0;
    try {
      for (const e of selectedEntries) {
        try {
          await api.s3Delete(e.path, e.dir);
          deleted++;
        } catch {
          failed++;
        }
      }
      if (failed > 0) {
        toast.warning(t("Deleted {deleted} item(s), {failed} failed.", { deleted, failed }));
      } else {
        toast.success(t("Deleted {count} item(s).", { count: deleted }));
      }
      setSelectedPaths(new Set());
      setDeleteOpen(false);
      loadDir(currentPathRef.current);
    } finally {
      setBulkBusy(false);
    }
  }, [selectedEntries, loadDir]);

  React.useEffect(() => {
    if (!hasMore) return;
    const el = loadMoreRef.current;
    if (!el || typeof IntersectionObserver === "undefined") return;
    const obs = new IntersectionObserver(
      (obsEntries) => {
        if (obsEntries.some((e) => e.isIntersecting)) {
          setVisibleCount((cur) => {
            const next = Math.min(cur + VISIBLE_BATCH_SIZE, entries.length);
            visibleCountsRef.current.set(currentPathRef.current, next);
            return next;
          });
        }
      },
      { rootMargin: "400px" },
    );
    obs.observe(el);
    return () => obs.disconnect();
  }, [hasMore, entries.length]);

  const openFile = React.useCallback((e: WorkspaceEntry) => {
    if (s3BinaryPreview(e.path)) {
      setOpenFileState({ path: e.path, size: e.size, binary: true });
      return;
    }
    api
      .s3Read(e.path)
      .then((f) => setOpenFileState(f))
      .catch((err) => toast.error(t("Failed to open file: {error}", { error: (err as Error).message })));
  }, []);

  const delEntry = React.useCallback(
    (e: WorkspaceEntry) => {
      const q = e.dir
        ? t('Confirm deleting directory "{name}"? (including everything inside)', { name: e.name })
        : t('Confirm deleting file "{name}"?', { name: e.name });
      if (!window.confirm(q)) return;
      api
        .s3Delete(e.path, e.dir)
        .then(() => {
          toast.success(t("Deleted"));
          loadDir(currentPathRef.current);
        })
        .catch((err) => toast.error(t("Delete failed: {error}", { error: (err as Error).message })));
    },
    [loadDir],
  );

  const doUpload = (files: FileList | null) => {
    if (!files || files.length === 0) return;
    api
      .s3Upload(path, Array.from(files))
      .then((r) => {
        toast.success(t("Uploaded {count} files", { count: r.uploaded }));
        loadDir(path);
      })
      .catch((err) => toast.error(t("Upload failed: {error}", { error: (err as Error).message })))
      .finally(() => {
        if (uploadRef.current) uploadRef.current.value = "";
      });
  };

  const startResize = React.useCallback((ev: React.PointerEvent<HTMLButtonElement>) => {
    ev.preventDefault();
    setSheetExpanded(false);
    setResizing(true);
    const clamp = (w: number) =>
      Math.max(MIN_SHEET_WIDTH, Math.min(w, Math.max(MIN_SHEET_WIDTH, window.innerWidth - 48)));
    let latest = clamp(window.innerWidth - ev.clientX);
    setSheetWidth(latest);
    const onMove = (m: PointerEvent) => {
      latest = clamp(window.innerWidth - m.clientX);
      setSheetWidth(latest);
    };
    const onUp = () => {
      setResizing(false);
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
      try {
        window.localStorage.setItem(SHEET_WIDTH_STORAGE_KEY, String(Math.round(latest)));
      } catch {
        // Ignore storage errors.
      }
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onUp);
  }, []);

  const crumbs = React.useMemo(() => {
    const parts = path ? path.split("/") : [];
    const acc: { name: string; path: string }[] = [{ name: config.bucket || t("S3 Storage"), path: "" }];
    let cur = "";
    for (const part of parts) {
      cur = cur ? `${cur}/${part}` : part;
      acc.push({ name: part, path: cur });
    }
    return acc;
  }, [path, config.bucket]);

  const binInfo = openFileState ? s3BinaryPreview(openFileState.path) : null;

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 items-center gap-1 text-sm">
          <CloudIcon className="mr-1 size-4 shrink-0 text-sky-500" />
          {crumbs.map((c, i) => (
            <React.Fragment key={c.path}>
              {i > 0 && <span className="text-muted-foreground">/</span>}
              <button
                type="button"
                onClick={() => navigateTo(c.path)}
                className={cn(
                  "max-w-[180px] truncate rounded px-1.5 py-0.5 hover:bg-accent",
                  i === crumbs.length - 1 ? "font-medium text-foreground" : "text-muted-foreground",
                )}
              >
                {c.name}
              </button>
            </React.Fragment>
          ))}
          {configured && config.crypt_enabled && (
            <Badge variant="secondary" className="ml-2 gap-1 text-[10px]">
              <LockIcon className="size-3 text-amber-500" />
              rclone crypt
            </Badge>
          )}
          {configured && (config.tor_for_uploads || config.tor_for_downloads) && (
            <Badge
              variant="secondary"
              className="ml-1 gap-1 font-mono text-[10px] text-violet-600 dark:text-violet-400"
            >
              Tor {config.tor_for_uploads && config.tor_for_downloads ? "↑↓" : config.tor_for_uploads ? "↑" : "↓"}
            </Badge>
          )}
        </div>

        <div className="flex items-center gap-2">
          {configured && (
            <>
              <div className="flex items-center rounded-md border bg-background p-0.5">
                <Tooltip>
                  <TooltipTrigger asChild>
                    <Button
                      type="button"
                      variant={viewMode === "list" ? "secondary" : "ghost"}
                      size="icon"
                      className="size-7"
                      aria-label={t("List view")}
                      onClick={() => setViewMode("list")}
                    >
                      <ListIcon className="size-4" />
                    </Button>
                  </TooltipTrigger>
                  <TooltipContent side="bottom">{t("List view")}</TooltipContent>
                </Tooltip>
                <Tooltip>
                  <TooltipTrigger asChild>
                    <Button
                      type="button"
                      variant={viewMode === "grid" ? "secondary" : "ghost"}
                      size="icon"
                      className="size-7"
                      aria-label={t("Grid view")}
                      onClick={() => setViewMode("grid")}
                    >
                      <LayoutGridIcon className="size-4" />
                    </Button>
                  </TooltipTrigger>
                  <TooltipContent side="bottom">{t("Grid view")}</TooltipContent>
                </Tooltip>
              </div>
              <Button variant="outline" size="sm" onClick={() => uploadRef.current?.click()}>
                <UploadIcon /> {t("Upload")}
              </Button>
              <Button variant="ghost" size="icon" className="size-8" onClick={() => loadDir(path)} title={t("Refresh")}>
                <RefreshCwIcon className={cn("size-4", loading && "animate-spin")} />
              </Button>
              <input
                ref={uploadRef}
                type="file"
                multiple
                className="hidden"
                onChange={(e) => doUpload(e.target.files)}
              />
            </>
          )}
          <Button variant="outline" size="sm" onClick={() => setConfigOpen(true)}>
            <Settings2Icon className="size-4" /> {t("Configure S3")}
          </Button>
        </div>
      </div>

      {configured && (
        <StorageBulkBar
          mode="s3"
          selectedEntries={selectedEntries}
          busy={bulkBusy}
          onClear={() => setSelectedPaths(new Set())}
          onTransfer={() => setTransferOpen(true)}
          onDownload={() => void handleBulkDownload()}
          onDownloadZip={() => void handleBulkDownloadZip()}
          onDelete={() => setDeleteOpen(true)}
        />
      )}

      {configured === false ? (
        <Card>
          <CardContent className="flex flex-col items-center justify-center gap-3 py-16 text-center">
            <CloudIcon className="size-10 text-muted-foreground/60" />
            <div className="space-y-1">
              <p className="font-medium text-sm">{t("S3 Storage is not configured")}</p>
              <p className="max-w-md text-muted-foreground text-xs">
                {t("Connect an S3-compatible bucket to browse and preview files live without syncing locally.")}
              </p>
            </div>
            <Button onClick={() => setConfigOpen(true)}>
              <Settings2Icon className="size-4" /> {t("Configure S3")}
            </Button>
          </CardContent>
        </Card>
      ) : viewMode === "grid" ? (
        <div className="flex flex-col gap-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-muted-foreground text-xs">
              <Checkbox
                id="s3-grid-select-all"
                checked={allSelected ? true : someSelected ? "indeterminate" : false}
                onCheckedChange={toggleSelectAll}
                aria-label={t("Select all")}
              />
              <label htmlFor="s3-grid-select-all" className="cursor-pointer">
                {t("Select all")}
              </label>
            </div>
            <div className="flex items-center gap-1">
              {(
                [
                  ["name", t("Name")],
                  ["size", t("Size")],
                  ["mtime", t("Modified")],
                ] as const
              ).map(([field, label]) => {
                const active = sortPref.field === field;
                return (
                  <Button
                    key={field}
                    type="button"
                    variant={active ? "secondary" : "ghost"}
                    size="xs"
                    onClick={() => handleSort(field)}
                    className="gap-1"
                  >
                    <span>{label}</span>
                    {active &&
                      (sortPref.direction === "asc" ? (
                        <ArrowUpIcon className="size-3" />
                      ) : (
                        <ArrowDownIcon className="size-3" />
                      ))}
                  </Button>
                );
              })}
            </div>
          </div>
          {visibleEntries.length === 0 ? (
            <Card>
              <CardContent className="py-12 text-center text-muted-foreground text-sm">
                {loading ? t("Loading…") : t("Empty directory")}
              </CardContent>
            </Card>
          ) : (
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-5 xl:grid-cols-6">
              {visibleEntries.map((entry) => {
                const imgType = entry.dir ? null : workspaceImageType(entry.path);
                const isSelected = selectedPaths.has(entry.path);
                return (
                  <div
                    key={entry.path}
                    className={cn(
                      "group relative flex flex-col overflow-hidden rounded-lg border bg-card text-card-foreground shadow-xs hover:border-primary/40",
                      isSelected && "border-primary ring-1 ring-primary/40",
                    )}
                  >
                    <div
                      className={cn(
                        "absolute top-1.5 left-1.5 z-10 rounded bg-background/90 p-1 shadow-xs transition-opacity",
                        isSelected ? "opacity-100" : "opacity-0 group-hover:opacity-100",
                      )}
                    >
                      <Checkbox
                        checked={isSelected}
                        onCheckedChange={() => toggleSelect(entry.path)}
                        aria-label={entry.name}
                      />
                    </div>
                    <div className="absolute top-1.5 right-1.5 z-10 flex items-center gap-0.5 rounded-md border bg-background/90 p-0.5 opacity-0 transition-opacity group-hover:opacity-100">
                      {!entry.dir && (
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon"
                          className="size-6"
                          title={t("Download")}
                          onClick={(ev) => {
                            ev.stopPropagation();
                            void api.s3Download(entry.path);
                          }}
                        >
                          <DownloadIcon className="size-3.5" />
                        </Button>
                      )}
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon"
                        className="size-6 text-destructive"
                        title={t("Delete")}
                        onClick={(ev) => {
                          ev.stopPropagation();
                          delEntry(entry);
                        }}
                      >
                        <Trash2Icon className="size-3.5" />
                      </Button>
                    </div>
                    <button
                      type="button"
                      onClick={() => (entry.dir ? navigateTo(entry.path) : openFile(entry))}
                      className="flex flex-1 flex-col text-left"
                    >
                      {entry.dir ? (
                        <div className="flex aspect-[4/3] w-full items-center justify-center bg-blue-500/5">
                          <FolderIcon className="size-11 text-blue-500" />
                        </div>
                      ) : imgType ? (
                        <S3GridThumbnail path={entry.path} size={entry.size} type={imgType} />
                      ) : (
                        <div className="flex aspect-[4/3] w-full items-center justify-center bg-muted/25">
                          <S3FileIcon path={entry.path} className="size-9" />
                        </div>
                      )}
                      <div className="flex flex-col gap-0.5 border-t px-2.5 py-2">
                        <span className="truncate font-medium font-mono text-xs" title={entry.name}>
                          {entry.name}
                        </span>
                        <span className="text-[11px] text-muted-foreground">
                          {entry.dir ? t("Folder") : formatBytes(entry.size)}
                        </span>
                      </div>
                    </button>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      ) : (
        <Card>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-10">
                    <Checkbox
                      checked={allSelected ? true : someSelected ? "indeterminate" : false}
                      onCheckedChange={toggleSelectAll}
                      aria-label={t("Select all")}
                    />
                  </TableHead>
                  <SortableHead
                    field="name"
                    label={t("Name")}
                    activeField={sortPref.field}
                    direction={sortPref.direction}
                    onSort={handleSort}
                  />
                  <SortableHead
                    field="size"
                    label={t("Size")}
                    activeField={sortPref.field}
                    direction={sortPref.direction}
                    align="right"
                    className="w-28 text-right"
                    onSort={handleSort}
                  />
                  <SortableHead
                    field="mtime"
                    label={t("Modified")}
                    activeField={sortPref.field}
                    direction={sortPref.direction}
                    className="w-40"
                    onSort={handleSort}
                  />
                  <TableHead className="w-24 text-right">{t("Actions")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {visibleEntries.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={5} className="py-10 text-center text-muted-foreground text-sm">
                      {loading ? t("Loading…") : t("Empty directory")}
                    </TableCell>
                  </TableRow>
                )}
                {visibleEntries.map((e) => {
                  const isSelected = selectedPaths.has(e.path);
                  return (
                    <TableRow key={e.path} className={cn(isSelected && "bg-primary/5")}>
                      <TableCell className="w-10">
                        <Checkbox
                          checked={isSelected}
                          onCheckedChange={() => toggleSelect(e.path)}
                          aria-label={e.name}
                        />
                      </TableCell>
                      <TableCell>
                        <button
                          type="button"
                          onClick={() => (e.dir ? navigateTo(e.path) : openFile(e))}
                          className="flex items-center gap-2 text-left hover:underline"
                        >
                          {e.dir ? (
                            <FolderIcon className="size-4 shrink-0 text-blue-500" />
                          ) : (
                            <S3FileIcon path={e.path} className="size-4 shrink-0" />
                          )}
                          <span className="truncate font-mono text-sm">{e.name}</span>
                        </button>
                      </TableCell>
                      <TableCell className="text-right font-mono text-muted-foreground text-xs">
                        {e.dir ? "—" : formatBytes(e.size)}
                      </TableCell>
                      <TableCell className="text-muted-foreground text-xs">
                        {e.mtime ? formatShortDateTime(e.mtime, { year: true, seconds: false }) : "—"}
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center justify-end gap-1">
                          {!e.dir && (
                            <Button
                              variant="ghost"
                              size="icon"
                              className="size-7"
                              title={t("Download")}
                              onClick={() => void api.s3Download(e.path)}
                            >
                              <DownloadIcon className="size-3.5" />
                            </Button>
                          )}
                          <Button
                            variant="ghost"
                            size="icon"
                            className="size-7 text-destructive"
                            title={t("Delete")}
                            onClick={() => delEntry(e)}
                          >
                            <Trash2Icon className="size-3.5" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      {hasMore && (
        <div ref={loadMoreRef} className="flex justify-center py-2">
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="font-mono text-muted-foreground text-xs"
            onClick={() =>
              setVisibleCount((cur) => {
                const next = Math.min(cur + VISIBLE_BATCH_SIZE, entries.length);
                visibleCountsRef.current.set(currentPathRef.current, next);
                return next;
              })
            }
          >
            {visibleEntries.length} / {entries.length}
          </Button>
        </div>
      )}

      <Sheet
        open={openFileState !== null}
        onOpenChange={(open) => {
          if (!open) setOpenFileState(null);
        }}
      >
        <SheetContent
          style={sheetExpanded ? undefined : { width: `${sheetWidth}px`, maxWidth: "calc(100vw - 2rem)" }}
          className={cn(
            "flex flex-col gap-0 p-0",
            sheetExpanded ? "w-[96vw] sm:max-w-[96vw]" : "sm:max-w-none",
            resizing && "select-none",
          )}
        >
          <button
            type="button"
            aria-label={t("Resize panel")}
            onPointerDown={startResize}
            className="group absolute inset-y-0 -left-1 z-20 hidden w-2.5 cursor-col-resize items-center justify-center sm:flex"
          >
            <span className="h-12 w-1 rounded-full bg-border transition-colors group-hover:bg-primary/60" />
          </button>
          {openFileState && (
            <>
              <SheetHeader className="border-b pr-20">
                <div className="flex items-center justify-between gap-2">
                  <SheetTitle className="truncate font-mono text-sm">{openFileState.path}</SheetTitle>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon"
                    className="size-7 shrink-0"
                    onClick={() => setSheetExpanded((v) => !v)}
                    title={sheetExpanded ? t("Collapse") : t("Expand")}
                  >
                    {sheetExpanded ? <Minimize2Icon className="size-3.5" /> : <Maximize2Icon className="size-3.5" />}
                  </Button>
                </div>
                <SheetDescription>{formatBytes(openFileState.size)}</SheetDescription>
              </SheetHeader>

              {binInfo ? (
                <S3BlobPreview
                  key={openFileState.path}
                  path={openFileState.path}
                  size={openFileState.size}
                  kind={binInfo.kind}
                  type={binInfo.type}
                />
              ) : openFileState.too_large ? (
                <S3TailPreview key={openFileState.path} path={openFileState.path} size={openFileState.size} />
              ) : openFileState.binary ? (
                <S3HexPreview key={openFileState.path} path={openFileState.path} size={openFileState.size} />
              ) : (
                <div className="flex min-h-0 flex-1 flex-col">
                  <WorkspaceTextPreview
                    content={openFileState.content ?? ""}
                    kind={workspacePreviewKind(openFileState.path)}
                  />
                  <div className="flex justify-end border-t p-3">
                    <Button variant="outline" onClick={() => void api.s3Download(openFileState.path)}>
                      <DownloadIcon /> {t("Download")}
                    </Button>
                  </div>
                </div>
              )}
            </>
          )}
        </SheetContent>
      </Sheet>

      <StorageTransferDialog
        open={transferOpen}
        onOpenChange={setTransferOpen}
        mode="s3"
        selectedEntries={selectedEntries}
        busy={bulkBusy}
        onConfirm={(destDir) => void handleBulkTransfer(destDir)}
      />

      <StorageBulkDeleteDialog
        open={deleteOpen}
        onOpenChange={setDeleteOpen}
        selectedEntries={selectedEntries}
        busy={bulkBusy}
        onConfirm={() => void handleBulkDelete()}
      />

      <S3ConfigDialog
        open={configOpen}
        onOpenChange={setConfigOpen}
        initialConfig={config}
        onSaved={(nextCfg, nextConfigured) => {
          setConfig(nextCfg);
          setConfigured(nextConfigured);
          setUrlPath("");
          if (nextConfigured) loadDir("");
        }}
      />
    </div>
  );
}
