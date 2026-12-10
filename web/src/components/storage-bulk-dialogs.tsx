"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  CloudUploadIcon,
  DownloadIcon,
  FileArchiveIcon,
  FileIcon,
  FolderIcon,
  HardDriveDownloadIcon,
  Loader2Icon,
  Trash2Icon,
  XIcon,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { t } from "@/i18n";
import type { WorkspaceEntry } from "@/lib/types";

export function StorageBulkBar({
  mode,
  selectedEntries,
  busy,
  onClear,
  onTransfer,
  onDownload,
  onDownloadZip,
  onDelete,
}: {
  mode: "workspace" | "s3";
  selectedEntries: WorkspaceEntry[];
  busy: boolean;
  onClear: () => void;
  onTransfer: () => void;
  onDownload: () => void;
  onDownloadZip: () => void;
  onDelete: () => void;
}) {
  if (selectedEntries.length === 0) return null;
  const fileCount = selectedEntries.filter((e) => !e.dir).length;

  return (
    <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-primary/30 bg-primary/5 px-3 py-2 text-sm">
      <div className="flex items-center gap-2">
        <span className="font-medium text-xs">{t("{count} selected", { count: selectedEntries.length })}</span>
        <Button type="button" variant="ghost" size="xs" onClick={onClear} disabled={busy}>
          <XIcon className="size-3.5" /> {t("Clear")}
        </Button>
      </div>
      <div className="flex flex-wrap items-center gap-1.5">
        <Button type="button" variant="secondary" size="xs" onClick={onTransfer} disabled={busy}>
          {busy ? (
            <Loader2Icon className="size-3.5 animate-spin" />
          ) : mode === "workspace" ? (
            <CloudUploadIcon className="size-3.5" />
          ) : (
            <HardDriveDownloadIcon className="size-3.5" />
          )}
          {mode === "workspace" ? t("Upload to S3") : t("Download to Workspace")}
        </Button>
        {fileCount > 0 && (
          <Button type="button" variant="outline" size="xs" onClick={onDownload} disabled={busy}>
            <DownloadIcon className="size-3.5" /> {t("Download")}
          </Button>
        )}
        <Button type="button" variant="outline" size="xs" onClick={onDownloadZip} disabled={busy}>
          {busy ? <Loader2Icon className="size-3.5 animate-spin" /> : <FileArchiveIcon className="size-3.5" />}
          {t("Download as .zip")}
        </Button>
        <Button type="button" variant="destructive" size="xs" onClick={onDelete} disabled={busy}>
          <Trash2Icon className="size-3.5" /> {t("Delete")}
        </Button>
      </div>
    </div>
  );
}

export function StorageTransferDialog({
  open,
  onOpenChange,
  mode,
  selectedEntries,
  busy,
  onConfirm,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  mode: "workspace" | "s3";
  selectedEntries: WorkspaceEntry[];
  busy: boolean;
  onConfirm: (destPath: string) => void;
}) {
  const [dest, setDest] = React.useState("");

  React.useEffect(() => {
    if (open) setDest("");
  }, [open]);

  const isToS3 = mode === "workspace";

  return (
    <Dialog open={open} onOpenChange={(v) => !busy && onOpenChange(v)}>
      <DialogContent className="overflow-hidden sm:max-w-lg">
        <DialogHeader className="min-w-0">
          <DialogTitle className="flex items-center gap-2">
            {isToS3 ? (
              <CloudUploadIcon className="size-4 text-sky-500" />
            ) : (
              <HardDriveDownloadIcon className="size-4 text-sky-500" />
            )}
            {isToS3 ? t("Upload to S3") : t("Download to Workspace")}
          </DialogTitle>
          <DialogDescription>
            {isToS3
              ? t(
                  "Transfer {count} selected item(s) to S3 Storage (encrypted on the fly if rclone crypt is enabled).",
                  {
                    count: selectedEntries.length,
                  },
                )
              : t("Transfer {count} selected item(s) from S3 Storage into Workspace (decrypted on the fly).", {
                  count: selectedEntries.length,
                })}
          </DialogDescription>
        </DialogHeader>

        <div className="min-w-0 space-y-3 py-1">
          <div className="min-w-0 space-y-1.5">
            <Label htmlFor="transfer-dest">{t("Destination folder (optional)")}</Label>
            <Input
              id="transfer-dest"
              placeholder={isToS3 ? "exfil/host1" : "s3-imports"}
              value={dest}
              onChange={(e) => setDest(e.target.value)}
              disabled={busy}
            />
          </div>
          <div className="max-h-36 min-w-0 space-y-1 overflow-x-hidden overflow-y-auto rounded-md border bg-muted/20 p-2 font-mono text-xs">
            {selectedEntries.map((e) => (
              <div key={e.path} className="flex min-w-0 items-start gap-1.5">
                {e.dir ? (
                  <FolderIcon className="mt-0.5 size-3.5 shrink-0 text-blue-500" />
                ) : (
                  <FileIcon className="mt-0.5 size-3.5 shrink-0 text-muted-foreground" />
                )}
                <span className="min-w-0 flex-1 break-all" title={e.path}>
                  {e.path}
                </span>
              </div>
            ))}
          </div>
        </div>

        <DialogFooter className="gap-2">
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)} disabled={busy}>
            {t("Cancel")}
          </Button>
          <Button type="button" onClick={() => onConfirm(dest.trim())} disabled={busy}>
            {busy && <Loader2Icon className="size-3.5 animate-spin" />}
            {isToS3 ? t("Upload to S3") : t("Download to Workspace")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function StorageBulkDeleteDialog({
  open,
  onOpenChange,
  selectedEntries,
  busy,
  onConfirm,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  selectedEntries: WorkspaceEntry[];
  busy: boolean;
  onConfirm: () => void;
}) {
  const folderCount = selectedEntries.filter((e) => e.dir).length;

  return (
    <Dialog open={open} onOpenChange={(v) => !busy && onOpenChange(v)}>
      <DialogContent className="overflow-hidden sm:max-w-lg">
        <DialogHeader className="min-w-0">
          <DialogTitle className="flex items-center gap-2 text-destructive">
            <AlertTriangleIcon className="size-4" />
            {t("Confirm permanent deletion")}
          </DialogTitle>
          <DialogDescription>
            {folderCount > 0
              ? t(
                  "Delete {count} selected item(s), including {folders} folder(s) and everything inside? This cannot be undone.",
                  {
                    count: selectedEntries.length,
                    folders: folderCount,
                  },
                )
              : t("Delete {count} selected file(s)? This cannot be undone.", {
                  count: selectedEntries.length,
                })}
          </DialogDescription>
        </DialogHeader>

        <div className="max-h-44 min-w-0 space-y-1 overflow-x-hidden overflow-y-auto rounded-md border border-destructive/20 bg-destructive/5 p-2 font-mono text-xs">
          {selectedEntries.map((e) => (
            <div key={e.path} className="flex min-w-0 items-start gap-1.5">
              {e.dir ? (
                <FolderIcon className="mt-0.5 size-3.5 shrink-0 text-blue-500" />
              ) : (
                <FileIcon className="mt-0.5 size-3.5 shrink-0 text-muted-foreground" />
              )}
              <span className="min-w-0 flex-1 break-all" title={e.path}>
                {e.path}
              </span>
            </div>
          ))}
        </div>

        <DialogFooter className="gap-2">
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)} disabled={busy}>
            {t("Cancel")}
          </Button>
          <Button type="button" variant="destructive" onClick={onConfirm} disabled={busy}>
            {busy && <Loader2Icon className="size-3.5 animate-spin" />}
            {t("Delete permanently")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
