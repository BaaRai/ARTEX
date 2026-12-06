"use client";

import * as React from "react";

import {
  ArrowDownIcon,
  ArrowUpIcon,
  DownloadIcon,
  EyeIcon,
  FolderIcon,
  FolderPlusIcon,
  HardDriveIcon,
  LayoutGridIcon,
  ListIcon,
  Maximize2Icon,
  Minimize2Icon,
  PencilIcon,
  RefreshCwIcon,
  SaveIcon,
  Trash2Icon,
  UploadIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { SortableHead } from "@/components/ui/sortable-head";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useQueryState } from "@/hooks/use-query-state";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatBytes, formatShortDateTime } from "@/lib/format";
import { useStoredSortPreference } from "@/lib/sort-preference";
import type { WorkspaceEntry, WorkspaceFile } from "@/lib/types";
import { cn } from "@/lib/utils";

import {
  WorkspaceDocumentPreview,
  WorkspaceHexPreview,
  WorkspaceImagePreview,
  WorkspaceMediaPreview,
  WorkspacePdfPreview,
  WorkspacePresentationPreview,
  WorkspaceSpreadsheetPreview,
  WorkspaceTailPreview,
  WorkspaceTextPreview,
} from "./_components/file-preview";
import { WorkspaceFileIcon, WorkspaceGrid } from "./_components/workspace-grid";
import {
  sortWorkspaceEntries,
  type WorkspaceSortField,
  workspaceAudioType,
  workspaceBinaryPreviewType,
  workspaceImageType,
  workspacePreviewKind,
  workspaceVideoType,
} from "./_state/file-preview";
import {
  initialWorkspacePageState,
  type WorkspaceEditorMode,
  type WorkspaceViewMode,
  workspacePageReducer,
} from "./_state/workspace-page.reducer";

const VIEW_MODE_STORAGE_KEY = "artex.workspace.viewMode";
const SORT_STORAGE_KEY = "artex.workspace.sort";
const WORKSPACE_SORT_FIELDS: readonly WorkspaceSortField[] = ["name", "size", "mtime"];
const SHEET_WIDTH_STORAGE_KEY = "artex.workspace.sheetWidth";
const DEFAULT_SHEET_WIDTH = 768;
const MIN_SHEET_WIDTH = 420;
const VISIBLE_BATCH_SIZE = 150;

const WorkspaceTable = React.memo(function WorkspaceTable({
  entries,
  loading,
  sortField,
  sortDirection,
  onSort,
  onNavigate,
  onOpenFile,
  onDownload,
  onDelete,
}: {
  entries: WorkspaceEntry[];
  loading: boolean;
  sortField: WorkspaceSortField;
  sortDirection: "asc" | "desc";
  onSort: (field: WorkspaceSortField) => void;
  onNavigate: (path: string) => void;
  onOpenFile: (entry: WorkspaceEntry) => void;
  onDownload: (path: string) => void;
  onDelete: (entry: WorkspaceEntry) => void;
}) {
  return (
    <Card>
      <CardContent className="p-0">
        <Table>
          <TableHeader>
            <TableRow>
              <SortableHead
                field="name"
                label={t("Name")}
                activeField={sortField}
                direction={sortDirection}
                onSort={onSort}
              />
              <SortableHead
                field="size"
                label={t("Size")}
                activeField={sortField}
                direction={sortDirection}
                align="right"
                className="w-28 text-right"
                onSort={onSort}
              />
              <SortableHead
                field="mtime"
                label={t("Modified")}
                activeField={sortField}
                direction={sortDirection}
                className="w-40"
                onSort={onSort}
              />
              <TableHead className="w-24 text-right">{t("Actions")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {entries.length === 0 && (
              <TableRow>
                <TableCell colSpan={4} className="text-muted-foreground py-10 text-center text-sm">
                  {loading ? t("Loading…") : t("Empty directory")}
                </TableCell>
              </TableRow>
            )}
            {entries.map((e) => (
              <TableRow key={e.path}>
                <TableCell>
                  <button
                    type="button"
                    onClick={() => (e.dir ? onNavigate(e.path) : onOpenFile(e))}
                    className="flex items-center gap-2 text-left hover:underline"
                  >
                    {e.dir ? (
                      <FolderIcon className="size-4 shrink-0 text-blue-500" />
                    ) : (
                      <WorkspaceFileIcon path={e.path} className="size-4 shrink-0" />
                    )}
                    <span className="truncate font-mono text-sm">{e.name}</span>
                  </button>
                </TableCell>
                <TableCell className="text-muted-foreground text-right font-mono text-xs">
                  {e.dir ? "—" : formatBytes(e.size)}
                </TableCell>
                <TableCell className="text-muted-foreground text-xs">
                  {formatShortDateTime(e.mtime, { year: true, seconds: false })}
                </TableCell>
                <TableCell>
                  <div className="flex items-center justify-end gap-1">
                    {!e.dir && (
                      <Button
                        variant="ghost"
                        size="icon"
                        className="size-7"
                        title={t("Download")}
                        onClick={() => onDownload(e.path)}
                      >
                        <DownloadIcon className="size-3.5" />
                      </Button>
                    )}
                    <Button
                      variant="ghost"
                      size="icon"
                      className="text-destructive size-7"
                      title={t("Delete")}
                      onClick={() => onDelete(e)}
                    >
                      <Trash2Icon className="size-3.5" />
                    </Button>
                  </div>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  );
});

/**
 * What the file sheet shows: an image, PDF, video, audio, text preview/editor,
 * the tail of a large text file, or a binary hex/ASCII inspector.
 */
function sheetView(
  file: WorkspaceFile,
): "image" | "pdf" | "video" | "audio" | "spreadsheet" | "document" | "presentation" | "text" | "tail" | "hex" {
  const bin = workspaceBinaryPreviewType(file.path);
  if (bin) return bin.kind;
  if (file.too_large) return "tail";
  if (file.binary) return "hex";
  return "text";
}

export default function WorkspacePage() {
  const [urlPath, setUrlPath] = useQueryState("path", "");
  const [state, dispatch] = React.useReducer(workspacePageReducer, urlPath, (initialPath) => ({
    ...initialWorkspacePageState,
    path: initialPath,
  }));
  React.useEffect(() => {
    dispatch({ type: "pathChanged", path: urlPath });
  }, [urlPath]);
  const path = urlPath;
  const currentPathRef = React.useRef(path);
  const scrollPositionsRef = React.useRef<Map<string, number>>(new Map());
  const visibleCountsRef = React.useRef<Map<string, number>>(new Map());
  const pendingScrollRestoreRef = React.useRef<string | null>(null);
  const [visibleCount, setVisibleCount] = React.useState(VISIBLE_BATCH_SIZE);
  const loadMoreRef = React.useRef<HTMLDivElement>(null);

  React.useEffect(() => {
    currentPathRef.current = path;
    pendingScrollRestoreRef.current = path;
    setVisibleCount(visibleCountsRef.current.get(path) ?? VISIBLE_BATCH_SIZE);
  }, [path]);

  // Continuously remember the scroll position for the active folder so both
  // breadcrumb clicks and browser Back/Forward restore the exact scroll offset.
  React.useEffect(() => {
    const onScroll = () => {
      scrollPositionsRef.current.set(currentPathRef.current, window.scrollY);
    };
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  const navigateTo = React.useCallback(
    (nextPath: string) => {
      scrollPositionsRef.current.set(currentPathRef.current, window.scrollY);
      pendingScrollRestoreRef.current = nextPath;
      setUrlPath(nextPath);
      dispatch({ type: "pathChanged", path: nextPath });
    },
    [setUrlPath],
  );
  const { list, viewMode } = state;
  const [sortPref, setSortPref] = useStoredSortPreference<WorkspaceSortField>(
    SORT_STORAGE_KEY,
    WORKSPACE_SORT_FIELDS,
    "name",
    "asc",
  );
  const handleSort = React.useCallback(
    (field: WorkspaceSortField) => {
      setSortPref((cur) => {
        if (cur.field === field) {
          return { field, direction: cur.direction === "asc" ? "desc" : "asc" };
        }
        return { field, direction: field === "name" ? "asc" : "desc" };
      });
    },
    [setSortPref],
  );
  const entries = React.useMemo(
    () => sortWorkspaceEntries(list.items, sortPref.field, sortPref.direction),
    [list.items, sortPref.field, sortPref.direction],
  );
  const visibleEntries = React.useMemo(() => entries.slice(0, visibleCount), [entries, visibleCount]);
  const hasMoreEntries = visibleCount < entries.length;

  React.useEffect(() => {
    if (!hasMoreEntries) return;
    const el = loadMoreRef.current;
    if (!el || typeof IntersectionObserver === "undefined") return;
    const observer = new IntersectionObserver(
      (obsEntries) => {
        if (obsEntries.some((entry) => entry.isIntersecting)) {
          setVisibleCount((cur) => {
            const next = Math.min(cur + VISIBLE_BATCH_SIZE, entries.length);
            visibleCountsRef.current.set(currentPathRef.current, next);
            return next;
          });
        }
      },
      { rootMargin: "400px" },
    );
    observer.observe(el);
    return () => observer.disconnect();
  }, [hasMoreEntries, entries.length]);
  // Counts as loading until the first listing settles (the list starts out idle).
  const loading = list.loading || !list.loaded;
  const { editor: edit, mkdir } = state;
  const [sheetExpanded, setSheetExpanded] = React.useState(false);
  const [sheetWidth, setSheetWidth] = React.useState(DEFAULT_SHEET_WIDTH);
  const [resizing, setResizing] = React.useState(false);
  const uploadRef = React.useRef<HTMLInputElement>(null);

  React.useEffect(() => {
    try {
      const saved = window.localStorage.getItem(VIEW_MODE_STORAGE_KEY);
      if (saved === "grid" || saved === "list") {
        dispatch({ type: "viewModeChanged", viewMode: saved });
      }
      const savedWidth = Number(window.localStorage.getItem(SHEET_WIDTH_STORAGE_KEY));
      if (Number.isFinite(savedWidth) && savedWidth >= MIN_SHEET_WIDTH) {
        setSheetWidth(Math.min(savedWidth, Math.max(MIN_SHEET_WIDTH, window.innerWidth - 48)));
      }
    } catch {
      // Ignore storage errors (private mode / disabled storage).
    }
  }, []);

  const startResize = React.useCallback((ev: React.PointerEvent<HTMLButtonElement>) => {
    ev.preventDefault();
    setSheetExpanded(false);
    setResizing(true);

    const clamp = (w: number) =>
      Math.max(MIN_SHEET_WIDTH, Math.min(w, Math.max(MIN_SHEET_WIDTH, window.innerWidth - 48)));
    let latestWidth = clamp(window.innerWidth - ev.clientX);
    setSheetWidth(latestWidth);

    const onMove = (moveEv: PointerEvent) => {
      latestWidth = clamp(window.innerWidth - moveEv.clientX);
      setSheetWidth(latestWidth);
    };
    const onUp = () => {
      setResizing(false);
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
      try {
        window.localStorage.setItem(SHEET_WIDTH_STORAGE_KEY, String(Math.round(latestWidth)));
      } catch {
        // Ignore storage errors.
      }
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onUp);
  }, []);

  const setViewMode = React.useCallback((next: WorkspaceViewMode) => {
    dispatch({ type: "viewModeChanged", viewMode: next });
    try {
      window.localStorage.setItem(VIEW_MODE_STORAGE_KEY, next);
    } catch {
      // Ignore storage errors.
    }
  }, []);

  const loadSequence = React.useRef(0);
  const load = React.useCallback((p: string) => {
    const sequence = ++loadSequence.current;
    dispatch({ type: "list/loadStarted" });
    api
      .workspaceList(p)
      .then((r) => {
        if (sequence === loadSequence.current) {
          dispatch({ type: "directoryLoaded", path: r.path, entries: r.entries });
        }
      })
      .catch((e) => toast.error(t("Failed to read directory: {error}", { error: (e as Error).message })))
      .finally(() => {
        if (sequence === loadSequence.current) dispatch({ type: "list/loadFinished" });
      });
  }, []);

  React.useEffect(() => {
    load(path);
    return () => {
      loadSequence.current++;
    };
  }, [load, path]);

  React.useEffect(() => {
    if (loading || state.path !== path) return;
    if (pendingScrollRestoreRef.current !== path) return;
    pendingScrollRestoreRef.current = null;
    const saved = scrollPositionsRef.current.get(path) ?? 0;
    const frame = window.requestAnimationFrame(() => {
      window.scrollTo({ top: saved, behavior: "instant" });
    });
    return () => window.cancelAnimationFrame(frame);
  }, [loading, path, state.path]);

  const crumbs = React.useMemo(() => {
    const parts = path ? path.split("/") : [];
    const acc: { name: string; path: string }[] = [{ name: t("Workspace"), path: "" }];
    let cur = "";
    for (const part of parts) {
      cur = cur ? `${cur}/${part}` : part;
      acc.push({ name: part, path: cur });
    }
    return acc;
  }, [path]);

  const openFile = React.useCallback((e: WorkspaceEntry) => {
    // Images, PDFs, audio, and video skip /workspace/read, which would read up to 2 MiB only to report them as binary.
    if (workspaceBinaryPreviewType(e.path)) {
      dispatch({ type: "fileOpened", file: { path: e.path, size: e.size, binary: true } });
      return;
    }
    api
      .workspaceRead(e.path)
      .then((f) => dispatch({ type: "fileOpened", file: f }))
      .catch((err) => toast.error(t("Failed to open file: {error}", { error: (err as Error).message })));
  }, []);

  const downloadFile = React.useCallback((filePath: string) => {
    api
      .workspaceDownload(filePath)
      .catch((err) => toast.error(t("Download failed: {error}", { error: (err as Error).message })));
  }, []);

  const saveFile = () => {
    if (!edit) return;
    dispatch({ type: "saveStarted" });
    api
      .workspaceWrite(edit.file.path, edit.content)
      .then(() => {
        toast.success(t("Saved"));
        dispatch({ type: "saveSucceeded" });
        load(path);
      })
      .catch((err) => {
        toast.error(t("Save failed: {error}", { error: (err as Error).message }));
        dispatch({ type: "saveFailed" });
      });
  };

  const del = React.useCallback(
    (e: WorkspaceEntry) => {
      const question = e.dir
        ? t('Confirm deleting directory "{name}"? (including everything inside)', { name: e.name })
        : t('Confirm deleting file "{name}"?', { name: e.name });
      if (!window.confirm(question)) return;
      api
        .workspaceDelete(e.path)
        .then(() => {
          toast.success(t("Deleted"));
          load(currentPathRef.current);
        })
        .catch((err) => toast.error(t("Delete failed: {error}", { error: (err as Error).message })));
    },
    [load],
  );

  const doUpload = (files: FileList | null) => {
    if (!files || files.length === 0) return;
    api
      .workspaceUpload(path, Array.from(files))
      .then((r) => {
        toast.success(t("Uploaded {count} files", { count: r.uploaded }));
        load(path);
      })
      .catch((err) => toast.error(t("Upload failed: {error}", { error: (err as Error).message })))
      .finally(() => {
        if (uploadRef.current) uploadRef.current.value = "";
      });
  };

  const doMkdir = () => {
    const name = mkdir.name.trim();
    if (!name) return;
    const target = path ? `${path}/${name}` : name;
    api
      .workspaceMkdir(target)
      .then(() => {
        toast.success(t("Directory created"));
        dispatch({ type: "directoryCreated" });
        load(path);
      })
      .catch((err) => toast.error(t("Create failed: {error}", { error: (err as Error).message })));
  };

  const view = edit && sheetView(edit.file);

  return (
    <div className="flex flex-col gap-4">
      {/* Header: breadcrumb + actions */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 items-center gap-1 text-sm">
          <HardDriveIcon className="text-muted-foreground mr-1 size-4 shrink-0" />
          {crumbs.map((c, i) => (
            <React.Fragment key={c.path}>
              {i > 0 && <span className="text-muted-foreground">/</span>}
              <button
                type="button"
                onClick={() => navigateTo(c.path)}
                className={cn(
                  "max-w-[160px] truncate rounded px-1.5 py-0.5 hover:bg-accent",
                  i === crumbs.length - 1 ? "text-foreground font-medium" : "text-muted-foreground",
                )}
              >
                {c.name}
              </button>
            </React.Fragment>
          ))}
        </div>
        <div className="flex items-center gap-2">
          <div className="flex items-center rounded-md border bg-background p-0.5">
            <Tooltip>
              <TooltipTrigger asChild>
                <Button
                  type="button"
                  variant={viewMode === "list" ? "secondary" : "ghost"}
                  size="icon"
                  className="size-7"
                  aria-label={t("List view")}
                  aria-pressed={viewMode === "list"}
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
                  aria-pressed={viewMode === "grid"}
                  onClick={() => setViewMode("grid")}
                >
                  <LayoutGridIcon className="size-4" />
                </Button>
              </TooltipTrigger>
              <TooltipContent side="bottom">{t("Grid view")}</TooltipContent>
            </Tooltip>
          </div>
          <Button variant="outline" size="sm" onClick={() => dispatch({ type: "mkdirOpenChanged", open: true })}>
            <FolderPlusIcon /> {t("New folder")}
          </Button>
          <Button variant="outline" size="sm" onClick={() => uploadRef.current?.click()}>
            <UploadIcon /> {t("Upload")}
          </Button>
          <Button variant="ghost" size="icon" className="size-8" onClick={() => load(path)} title={t("Refresh")}>
            <RefreshCwIcon className={cn("size-4", loading && "animate-spin")} />
          </Button>
          <input ref={uploadRef} type="file" multiple className="hidden" onChange={(e) => doUpload(e.target.files)} />
        </div>
      </div>

      {viewMode === "grid" ? (
        <div className="flex flex-col gap-3">
          <div className="flex items-center justify-end gap-1">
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
          <WorkspaceGrid
            entries={visibleEntries}
            loading={loading}
            onNavigate={navigateTo}
            onOpenFile={openFile}
            onDownload={downloadFile}
            onDelete={del}
          />
        </div>
      ) : (
        <WorkspaceTable
          entries={visibleEntries}
          loading={loading}
          sortField={sortPref.field}
          sortDirection={sortPref.direction}
          onSort={handleSort}
          onNavigate={navigateTo}
          onOpenFile={openFile}
          onDownload={downloadFile}
          onDelete={del}
        />
      )}

      {hasMoreEntries && (
        <div ref={loadMoreRef} className="flex justify-center py-2">
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="text-muted-foreground font-mono text-xs"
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

      {/* File view / edit */}
      <Sheet open={edit !== null} onOpenChange={(o) => !o && dispatch({ type: "editorClosed" })}>
        <SheetContent
          side="right"
          style={{ width: sheetExpanded ? "92vw" : `${sheetWidth}px`, maxWidth: "100vw" }}
          className={cn(
            "flex flex-col gap-0 p-0 data-[side=right]:w-full data-[side=right]:sm:max-w-none",
            resizing ? "transition-none select-none" : "transition-[width] duration-150",
          )}
        >
          {/* Left-edge drag handle to resize the preview panel */}
          <button
            type="button"
            aria-label={t("Resize panel")}
            title={t("Resize panel")}
            onPointerDown={startResize}
            onKeyDown={(ev) => {
              if (ev.key !== "ArrowLeft" && ev.key !== "ArrowRight") return;
              ev.preventDefault();
              setSheetExpanded(false);
              const delta = ev.key === "ArrowLeft" ? 40 : -40;
              setSheetWidth((cur) => {
                const maxW = Math.max(MIN_SHEET_WIDTH, window.innerWidth - 48);
                const next = Math.max(MIN_SHEET_WIDTH, Math.min(cur + delta, maxW));
                try {
                  window.localStorage.setItem(SHEET_WIDTH_STORAGE_KEY, String(Math.round(next)));
                } catch {
                  // Ignore storage errors.
                }
                return next;
              });
            }}
            className="group absolute inset-y-0 left-0 z-20 -ml-1 hidden w-2.5 cursor-ew-resize items-center justify-center border-0 bg-transparent p-0 focus-visible:outline-none sm:flex"
          >
            <div
              className={cn(
                "h-full w-0.5 transition-colors group-hover:bg-primary/60 group-focus-visible:bg-primary",
                resizing ? "bg-primary" : "bg-transparent",
              )}
            />
            <div
              className={cn(
                "absolute h-10 w-1.5 rounded-full bg-border transition-colors group-hover:bg-primary/80 group-focus-visible:bg-primary",
                resizing && "bg-primary",
              )}
            />
          </button>
          {/* Transparent drag overlay so embedded PDF iframes never swallow pointer events while resizing */}
          {resizing && <div className="fixed inset-0 z-50 cursor-ew-resize" />}
          {edit && (
            <>
              <SheetHeader className="border-b p-4 pr-12">
                <div className="flex items-center justify-between gap-2">
                  <SheetTitle className="flex min-w-0 items-center gap-2 truncate font-mono text-sm">
                    <WorkspaceFileIcon path={edit.file.path} className="size-4 shrink-0" />
                    <span className="truncate" title={edit.file.path}>
                      {edit.file.path}
                    </span>
                  </SheetTitle>
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon"
                        className="size-7 shrink-0"
                        aria-label={sheetExpanded ? t("Collapse") : t("Expand")}
                        onClick={() => setSheetExpanded((v) => !v)}
                      >
                        {sheetExpanded ? <Minimize2Icon className="size-4" /> : <Maximize2Icon className="size-4" />}
                      </Button>
                    </TooltipTrigger>
                    <TooltipContent side="bottom">{sheetExpanded ? t("Collapse") : t("Expand")}</TooltipContent>
                  </Tooltip>
                </div>
                <span className="text-muted-foreground text-xs">{formatBytes(edit.file.size)}</span>
              </SheetHeader>

              {view === "image" && (
                <WorkspaceImagePreview
                  key={edit.file.path}
                  path={edit.file.path}
                  size={edit.file.size}
                  type={workspaceImageType(edit.file.path) ?? ""}
                />
              )}
              {view === "pdf" && (
                <WorkspacePdfPreview key={edit.file.path} path={edit.file.path} size={edit.file.size} />
              )}
              {view === "video" && (
                <WorkspaceMediaPreview
                  key={edit.file.path}
                  path={edit.file.path}
                  size={edit.file.size}
                  type={workspaceVideoType(edit.file.path) ?? ""}
                  kind="video"
                />
              )}
              {view === "audio" && (
                <WorkspaceMediaPreview
                  key={edit.file.path}
                  path={edit.file.path}
                  size={edit.file.size}
                  type={workspaceAudioType(edit.file.path) ?? ""}
                  kind="audio"
                />
              )}
              {view === "spreadsheet" && (
                <WorkspaceSpreadsheetPreview
                  key={edit.file.path}
                  path={edit.file.path}
                  size={edit.file.size}
                  type={workspaceBinaryPreviewType(edit.file.path)?.type ?? ""}
                />
              )}
              {view === "document" && (
                <WorkspaceDocumentPreview
                  key={edit.file.path}
                  path={edit.file.path}
                  size={edit.file.size}
                  type={workspaceBinaryPreviewType(edit.file.path)?.type ?? ""}
                />
              )}
              {view === "presentation" && (
                <WorkspacePresentationPreview
                  key={edit.file.path}
                  path={edit.file.path}
                  size={edit.file.size}
                  type={workspaceBinaryPreviewType(edit.file.path)?.type ?? ""}
                />
              )}
              {view === "tail" && (
                <WorkspaceTailPreview key={edit.file.path} path={edit.file.path} size={edit.file.size} />
              )}
              {view === "hex" && (
                <WorkspaceHexPreview key={edit.file.path} path={edit.file.path} size={edit.file.size} />
              )}
              {view === "text" && (
                <>
                  <Tabs
                    value={edit.mode}
                    onValueChange={(mode) => dispatch({ type: "editorModeChanged", mode: mode as WorkspaceEditorMode })}
                    className="min-h-0 flex-1 gap-0"
                  >
                    <div className="border-b px-3 py-2">
                      <TabsList>
                        <TabsTrigger value="preview">
                          <EyeIcon /> {t("Preview")}
                        </TabsTrigger>
                        <TabsTrigger value="edit">
                          <PencilIcon /> {t("Edit")}
                        </TabsTrigger>
                      </TabsList>
                    </div>
                    <TabsContent value="preview" className="flex min-h-0 flex-col">
                      <WorkspaceTextPreview
                        content={edit.content}
                        kind={workspacePreviewKind(edit.file.path)}
                        path={edit.file.path}
                      />
                    </TabsContent>
                    <TabsContent value="edit" className="min-h-0 p-3">
                      <Textarea
                        value={edit.content}
                        onChange={(ev) => dispatch({ type: "editorContentChanged", content: ev.target.value })}
                        spellCheck={false}
                        className="h-full min-h-[50vh] resize-none font-mono text-xs leading-relaxed"
                      />
                    </TabsContent>
                  </Tabs>
                  <SheetFooter className="flex-row items-center justify-between border-t p-3">
                    <span className="text-muted-foreground text-xs">
                      {edit.dirty ? t("Unsaved changes") : t("In sync")}
                    </span>
                    <div className="flex gap-2">
                      <Button variant="outline" onClick={() => api.workspaceDownload(edit.file.path)}>
                        <DownloadIcon /> {t("Download")}
                      </Button>
                      <Button onClick={saveFile} disabled={!edit.dirty || edit.saving}>
                        <SaveIcon /> {edit.saving ? t("Saving…") : t("Save")}
                      </Button>
                    </div>
                  </SheetFooter>
                </>
              )}
            </>
          )}
        </SheetContent>
      </Sheet>

      {/* New folder */}
      <Dialog open={mkdir.open} onOpenChange={(open) => dispatch({ type: "mkdirOpenChanged", open })}>
        <DialogContent className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle>{t("New folder")}</DialogTitle>
          </DialogHeader>
          <Input
            autoFocus
            value={mkdir.name}
            onChange={(e) => dispatch({ type: "mkdirNameChanged", name: e.target.value })}
            onKeyDown={(e) => e.key === "Enter" && doMkdir()}
            placeholder={t("Folder name")}
          />
          <DialogFooter>
            <Button variant="outline" onClick={() => dispatch({ type: "mkdirOpenChanged", open: false })}>
              {t("Cancel")}
            </Button>
            <Button onClick={doMkdir} disabled={!mkdir.name.trim()}>
              {t("Create")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
