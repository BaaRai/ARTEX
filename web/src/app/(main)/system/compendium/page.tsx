"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  BookOpenIcon,
  FileTextIcon,
  RefreshCwIcon,
  SaveIcon,
  Trash2Icon,
  UploadIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Separator } from "@/components/ui/separator";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Company, CompendiumPageHeader, CompendiumPageView, CompendiumSource } from "@/lib/types";

function ScopeBadge({ scope }: { scope: string }) {
  return scope === "base" ? (
    <Badge variant="secondary">{t("Base")}</Badge>
  ) : (
    <Badge variant="outline">{t("Customer")}</Badge>
  );
}

function StatsLine({ s }: { s: CompendiumSource }) {
  const st = s.stats;
  if (!st) return null;
  const warn = st.untitled > 0 || st.broken_links > 0 || st.broken_aliases > 0;
  return (
    <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-muted-foreground text-xs">
      <span>{t("{n} pages", { n: st.pages })}</span>
      <span>{t("{n} aliases", { n: st.aliases })}</span>
      <span>{t("{n} links", { n: st.cross_links })}</span>
      {warn && (
        <span className="inline-flex items-center gap-1 text-amber-600 dark:text-amber-500">
          <AlertTriangleIcon className="size-3" />
          {st.untitled > 0 && <span>{t("{n} untitled", { n: st.untitled })}</span>}
          {st.broken_links > 0 && <span>{t("{n} broken links", { n: st.broken_links })}</span>}
          {st.broken_aliases > 0 && <span>{t("{n} broken aliases", { n: st.broken_aliases })}</span>}
        </span>
      )}
    </div>
  );
}

export default function CompendiumPage() {
  const [sources, setSources] = React.useState<CompendiumSource[]>([]);
  const [loading, setLoading] = React.useState(true);

  // page browser (preview)
  const [openSource, setOpenSource] = React.useState<string | null>(null);
  const [pages, setPages] = React.useState<CompendiumPageHeader[]>([]);
  const [preview, setPreview] = React.useState<CompendiumPageView | null>(null);

  // import dialog
  const [importOpen, setImportOpen] = React.useState(false);
  const [importFile, setImportFile] = React.useState<File | null>(null);
  const [importing, setImporting] = React.useState(false);

  // per-company availability
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [companyId, setCompanyId] = React.useState<number | null>(null);
  const [enabled, setEnabled] = React.useState<Record<string, boolean>>({});
  const [saving, setSaving] = React.useState(false);

  const loadSources = React.useCallback(() => {
    setLoading(true);
    api
      .compendiumSources()
      .then(setSources)
      .catch((e) => toast.error(t("Failed to load compendium: {error}", { error: (e as Error).message })))
      .finally(() => setLoading(false));
  }, []);

  React.useEffect(() => {
    loadSources();
    api
      .companies()
      .then(setCompanies)
      .catch(() => undefined);
  }, [loadSources]);

  // Load the enabled set when a company is picked.
  const reloadCompanyScope = React.useCallback((id: number) => {
    api
      .companyCompendium(id)
      .then((r) => {
        const next: Record<string, boolean> = {};
        for (const s of r.customer) next[s.id] = s.enabled;
        setEnabled(next);
      })
      .catch((e) => toast.error(t("Failed to load scope: {error}", { error: (e as Error).message })));
  }, []);

  React.useEffect(() => {
    if (companyId == null) {
      setEnabled({});
      return;
    }
    reloadCompanyScope(companyId);
  }, [companyId, reloadCompanyScope]);

  const openPages = (sourceId: string) => {
    setOpenSource(sourceId);
    setPreview(null);
    setPages([]);
    api
      .compendiumPages(sourceId)
      .then(setPages)
      .catch((e) => toast.error(t("Failed to load pages: {error}", { error: (e as Error).message })));
  };

  const openPreview = (id: string) => {
    api
      .compendiumPage(id)
      .then(setPreview)
      .catch((e) => toast.error(t("Failed to load page: {error}", { error: (e as Error).message })));
  };

  const doImport = () => {
    if (!importFile) return;
    setImporting(true);
    api
      .importCompendium(importFile, true)
      .then((r) => {
        toast.success(t("Imported {id} ({n} files)", { id: r.id, n: r.files }));
        setImportOpen(false);
        setImportFile(null);
        loadSources();
      })
      .catch((e) => toast.error((e as Error).message))
      .finally(() => setImporting(false));
  };

  const doSetGlobal = (id: string, on: boolean) => {
    // optimistic
    setSources((prev) => prev.map((s) => (s.id === id ? { ...s, available_to_all: on } : s)));
    api
      .setCompendiumGlobal(id, on)
      .then(() => {
        toast.success(on ? t("Now available to all customers") : t("No longer available to all customers"));
        if (companyId != null) reloadCompanyScope(companyId);
      })
      .catch((e) => {
        toast.error((e as Error).message);
        loadSources();
      });
  };

  const doDelete = (id: string) => {
    if (!window.confirm(t("Delete imported corpus {id}? This removes it from disk.", { id }))) return;
    api
      .deleteCompendiumSource(id)
      .then(() => {
        toast.success(t("Deleted {id}", { id }));
        loadSources();
        if (companyId != null) reloadCompanyScope(companyId);
      })
      .catch((e) => toast.error((e as Error).message));
  };

  const saveScope = () => {
    if (companyId == null) return;
    const globalIds = new Set(sources.filter((s) => s.available_to_all).map((s) => s.id));
    const ids = Object.entries(enabled)
      .filter(([id, on]) => on && !globalIds.has(id))
      .map(([id]) => id);
    setSaving(true);
    api
      .setCompanyCompendium(companyId, ids)
      .then(() => toast.success(t("Saved")))
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSaving(false));
  };

  const customerSources = sources.filter((s) => s.scope === "customer");
  const baseSources = sources.filter((s) => s.scope === "base");

  return (
    <div className="flex flex-col gap-6 p-4 md:p-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 font-semibold text-xl">
            <BookOpenIcon className="size-5" />
            {t("Compendium")}
          </h1>
          <p className="mt-1 max-w-3xl text-muted-foreground text-sm">
            {t(
              "Reference corpora the agent searches on its own (docs_query) and reads a page at a time (docs_read). Base corpora are available to every customer; customer corpora are off until you assign them below.",
            )}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => setImportOpen(true)}>
            <UploadIcon className="size-4" />
            {t("Import corpus")}
          </Button>
          <Button variant="outline" size="sm" onClick={loadSources} disabled={loading}>
            <RefreshCwIcon className="size-4" />
            {t("Reload")}
          </Button>
        </div>
      </div>

      {/* Loaded data */}
      <Card>
        <CardHeader>
          <CardTitle>{t("Loaded data")}</CardTitle>
          <CardDescription>
            {t("Every corpus compiled into or imported by this instance. Click a corpus to browse its pages.")}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {loading ? (
            <p className="text-muted-foreground text-sm">{t("Loading…")}</p>
          ) : sources.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t("No corpora loaded.")}</p>
          ) : (
            <Table className="w-full table-fixed">
              <TableHeader>
                <TableRow>
                  <TableHead className="w-[32%]">{t("Corpus")}</TableHead>
                  <TableHead className="w-20">{t("Tag")}</TableHead>
                  <TableHead className="w-24">{t("Tier")}</TableHead>
                  <TableHead className="w-28">{t("All customers")}</TableHead>
                  <TableHead>{t("Covers")}</TableHead>
                  <TableHead className="w-14 text-right">{t("Pages")}</TableHead>
                  <TableHead className="w-12" />
                </TableRow>
              </TableHeader>
              <TableBody>
                {sources.map((s) => (
                  <TableRow key={s.id} className="cursor-pointer align-top" onClick={() => openPages(s.id)}>
                    <TableCell className="font-medium">
                      <div className="flex items-center gap-2">
                        <span className="truncate" title={s.label}>
                          {s.label}
                        </span>
                        {s.owner_company_id ? <Badge variant="secondary">{t("Agent-built")}</Badge> : null}
                      </div>
                      <div className="truncate font-mono text-muted-foreground text-xs" title={s.id}>
                        {s.id}
                      </div>
                      <StatsLine s={s} />
                    </TableCell>
                    <TableCell>{s.tag && <Badge variant="outline">{s.tag}</Badge>}</TableCell>
                    <TableCell>
                      <ScopeBadge scope={s.scope} />
                    </TableCell>
                    <TableCell onClick={(e) => e.stopPropagation()}>
                      {s.scope === "base" ? (
                        <span className="text-muted-foreground text-xs">{t("Always")}</span>
                      ) : s.owner_company_id ? (
                        <span className="text-muted-foreground text-xs">{t("Locked")}</span>
                      ) : (
                        <Switch
                          checked={s.available_to_all}
                          onCheckedChange={(v) => doSetGlobal(s.id, v)}
                          title={t("Make available to every customer")}
                        />
                      )}
                    </TableCell>
                    <TableCell className="whitespace-normal text-muted-foreground text-sm">
                      <span className="line-clamp-3 block" title={s.blurb}>
                        {s.blurb}
                      </span>
                    </TableCell>
                    <TableCell className="text-right tabular-nums">{s.stats?.pages ?? 0}</TableCell>
                    <TableCell>
                      {s.scope === "customer" && (
                        <Button
                          variant="ghost"
                          size="icon"
                          className="size-8 text-muted-foreground hover:text-destructive"
                          title={t("Delete corpus")}
                          onClick={(e) => {
                            e.stopPropagation();
                            doDelete(s.id);
                          }}
                        >
                          <Trash2Icon className="size-4" />
                        </Button>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {/* Per-customer availability */}
      <Card>
        <CardHeader>
          <CardTitle>{t("Availability per customer")}</CardTitle>
          <CardDescription>
            {t(
              "Pick a customer (company), then choose which customer-tier corpora its tasks may use. Base corpora are always available.",
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <div className="flex items-center gap-3">
            <span className="font-medium text-sm">{t("Customer")}</span>
            <NativeSelect
              value={companyId == null ? "" : String(companyId)}
              onChange={(e) => setCompanyId(e.target.value ? Number(e.target.value) : null)}
            >
              <NativeSelectOption value="">{t("Select a customer…")}</NativeSelectOption>
              {companies.map((c) => (
                <NativeSelectOption key={c.id} value={String(c.id)}>
                  {c.name}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>

          {companyId != null && (
            <>
              <Separator />
              {customerSources.length === 0 ? (
                <p className="text-muted-foreground text-sm">
                  {t(
                    "No customer-tier corpora have been imported yet. Use “Import corpus” above, or add a folder under the Compendium directory.",
                  )}
                </p>
              ) : (
                <div className="flex flex-col divide-y">
                  {customerSources.map((s) => (
                    <div key={s.id} className="flex items-center justify-between gap-4 py-3">
                      <div className="min-w-0">
                        <div className="flex items-center gap-2 font-medium">
                          <span className="truncate">{s.label}</span>
                          {s.tag && <Badge variant="outline">{s.tag}</Badge>}
                          {s.available_to_all && <Badge variant="secondary">{t("All customers")}</Badge>}
                        </div>
                        <div className="line-clamp-2 text-muted-foreground text-sm">
                          {s.available_to_all
                            ? t("Available to every customer (toggle it off in the table above).")
                            : s.blurb}
                        </div>
                      </div>
                      <Switch
                        checked={s.available_to_all || !!enabled[s.id]}
                        disabled={s.available_to_all}
                        onCheckedChange={(v) => setEnabled((prev) => ({ ...prev, [s.id]: v }))}
                      />
                    </div>
                  ))}
                </div>
              )}

              {baseSources.length > 0 && (
                <p className="text-muted-foreground text-xs">
                  {t("Always available (base): {list}", { list: baseSources.map((s) => s.label).join(", ") })}
                </p>
              )}

              <div>
                <Button onClick={saveScope} disabled={saving || customerSources.length === 0}>
                  <SaveIcon className="size-4" />
                  {t("Save")}
                </Button>
              </div>
            </>
          )}
        </CardContent>
      </Card>

      {/* Import dialog */}
      <Dialog open={importOpen} onOpenChange={setImportOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("Import a corpus")}</DialogTitle>
            <DialogDescription>
              {t(
                "Upload a .zip containing a corpus.json (its id names the corpus) and the markdown pages. It is imported as a customer-tier corpus, off until you assign it to a company.",
              )}
            </DialogDescription>
          </DialogHeader>
          <input
            type="file"
            accept=".zip"
            onChange={(e) => setImportFile(e.target.files?.[0] ?? null)}
            className="text-sm"
          />
          <DialogFooter>
            <Button variant="outline" onClick={() => setImportOpen(false)}>
              {t("Cancel")}
            </Button>
            <Button onClick={doImport} disabled={!importFile || importing}>
              <UploadIcon className="size-4" />
              {t("Import")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Page browser / preview */}
      <Sheet open={!!openSource} onOpenChange={(o) => !o && setOpenSource(null)}>
        <SheetContent className="flex w-full flex-col gap-0 sm:max-w-2xl">
          <SheetHeader>
            <SheetTitle className="flex items-center gap-2">
              <FileTextIcon className="size-4" />
              {preview ? preview.title : openSource}
            </SheetTitle>
          </SheetHeader>
          <div className="flex min-h-0 flex-1 flex-col overflow-auto p-4">
            {!preview ? (
              <div className="flex flex-col divide-y">
                {pages.length === 0 ? (
                  <p className="text-muted-foreground text-sm">{t("No pages.")}</p>
                ) : (
                  pages.map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      className="flex flex-col items-start rounded px-2 py-2 text-left hover:bg-muted/50"
                      onClick={() => openPreview(p.id)}
                    >
                      <span className="font-medium">{p.title}</span>
                      <span className="font-mono text-muted-foreground text-xs">{p.path}</span>
                      {!p.titled && (
                        <span className="text-amber-600 text-xs dark:text-amber-500">{t("no H1 title")}</span>
                      )}
                    </button>
                  ))
                )}
              </div>
            ) : (
              <>
                <Button variant="ghost" size="sm" className="mb-2 self-start" onClick={() => setPreview(null)}>
                  ← {t("Back to pages")}
                </Button>
                <div className="mb-2 font-mono text-muted-foreground text-xs">{preview.path}</div>
                <div className="text-sm">
                  <Markdown text={preview.body} />
                </div>
                {(preview.links?.length || preview.backlinks?.length) && (
                  <div className="mt-4 border-t pt-3 text-muted-foreground text-xs">
                    {preview.links?.length ? (
                      <div>
                        {t("Links:")} {preview.links.map((l) => l.title).join(", ")}
                      </div>
                    ) : null}
                    {preview.backlinks?.length ? (
                      <div>
                        {t("Backlinks:")} {preview.backlinks.map((l) => l.title).join(", ")}
                      </div>
                    ) : null}
                  </div>
                )}
              </>
            )}
          </div>
        </SheetContent>
      </Sheet>
    </div>
  );
}
