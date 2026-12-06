"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

import { BotIcon, FileIcon, FolderIcon, ListTodoIcon, Loader2Icon, Search } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Command,
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from "@/components/ui/command";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatBytes } from "@/lib/format";
import { NAVIGATION_EVENT } from "@/lib/navigation";
import type { FileSearchHit, GlobalSearchResponse, TaskSearchHit, WorkerSearchHit } from "@/lib/types";
import type { NavMainItem } from "@/navigation/sidebar/sidebar-items";
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";

type SearchItem = {
  id: string;
  group: string;
  label: string;
  url: string;
  icon?: NavMainItem["icon"];
  disabled?: boolean;
  newTab?: boolean;
};

const EMPTY_RESULTS: GlobalSearchResponse = { query: "", tasks: [], workers: [], files: [] };

const sidebarGroupLabels = new Set(sidebarItems.flatMap((group) => (group.label ? [group.label] : [])));

function getSubItemGroup(groupLabel: string | undefined, itemTitle: string) {
  return sidebarGroupLabels.has(itemTitle) ? (groupLabel ?? t("Other")) : itemTitle;
}

const searchItems: SearchItem[] = sidebarItems.flatMap((group) =>
  group.items.flatMap((item) => {
    if (item.subItems) {
      return item.subItems.map((sub) => ({
        id: sub.id,
        group: getSubItemGroup(group.label, item.title),
        label: sub.title,
        url: sub.url,
        icon: item.icon,
        disabled: sub.disabled,
        newTab: sub.newTab,
      }));
    }
    return [
      {
        id: item.id,
        group: group.label ?? t("Other"),
        label: item.title,
        url: item.url,
        icon: item.icon,
        disabled: item.disabled,
        newTab: item.newTab,
      },
    ];
  }),
);

function getAvailableItems(items: SearchItem[]) {
  return items.filter((item) => !item.disabled && !item.url.includes("coming-soon"));
}

const recommendations = getAvailableItems(searchItems);

function groupBy(items: SearchItem[]) {
  const groups = [...new Set(items.map((item) => item.group))];
  return groups.map((group) => ({
    group,
    items: items.filter((item) => item.group === group),
  }));
}

function parentDir(path: string): string {
  const idx = path.lastIndexOf("/");
  return idx > 0 ? path.slice(0, idx) : "";
}

function fuzzyMatch(query: string, text: string): boolean {
  const q = query.toLowerCase();
  const t = text.toLowerCase();
  if (t.includes(q)) return true;
  let qi = 0;
  for (let ti = 0; ti < t.length && qi < q.length; ti++) {
    if (t[ti] === q[qi]) qi++;
  }
  return qi === q.length;
}

export function SearchDialog() {
  const [open, setOpen] = React.useState(false);
  const [query, setQuery] = React.useState("");
  const [results, setResults] = React.useState<GlobalSearchResponse>(EMPTY_RESULTS);
  const [searching, setSearching] = React.useState(false);
  const router = useRouter();

  React.useEffect(() => {
    const down = (e: KeyboardEvent) => {
      if (e.key === "j" && (e.metaKey || e.ctrlKey)) {
        e.preventDefault();
        setOpen((prev) => !prev);
      }
    };
    document.addEventListener("keydown", down);
    return () => document.removeEventListener("keydown", down);
  }, []);

  React.useEffect(() => {
    const trimmed = query.trim();
    if (!open || !trimmed) {
      setResults(EMPTY_RESULTS);
      setSearching(false);
      return;
    }
    const controller = new AbortController();
    let pollTimer: number | undefined;
    let polls = 0;
    setSearching(true);

    const runSearch = () => {
      api
        .globalSearch(trimmed, controller.signal)
        .then((res) => {
          if (controller.signal.aborted) return;
          setResults(res);
          // While the full workspace index is still warming up in the background,
          // keep showing instant shallow hits and re-query until indexing finishes.
          if (res.indexing && polls < 25) {
            polls++;
            pollTimer = window.setTimeout(runSearch, 500);
          } else {
            setSearching(false);
          }
        })
        .catch(() => {
          if (!controller.signal.aborted) {
            setResults(EMPTY_RESULTS);
            setSearching(false);
          }
        });
    };

    const timer = window.setTimeout(runSearch, 180);

    return () => {
      window.clearTimeout(timer);
      if (pollTimer !== undefined) window.clearTimeout(pollTimer);
      controller.abort();
    };
  }, [open, query]);

  const handleOpenChange = (value: boolean) => {
    setOpen(value);
    if (!value) {
      setQuery("");
      setResults(EMPTY_RESULTS);
      setSearching(false);
    }
  };

  const navigate = (url: string, newTab = false) => {
    handleOpenChange(false);
    if (newTab) {
      window.open(url, "_blank", "noopener,noreferrer");
      return;
    }
    const target = new URL(url, window.location.origin);
    if (target.origin === window.location.origin && target.pathname === window.location.pathname) {
      if (target.href !== window.location.href) {
        window.history.pushState(null, "", target);
        window.dispatchEvent(new Event(NAVIGATION_EVENT));
      }
      return;
    }
    router.push(url);
  };

  const handleSelectNav = (item: SearchItem) => {
    if (item.disabled) return;
    navigate(item.url, item.newTab);
  };

  const handleSelectTask = (task: TaskSearchHit) => {
    navigate(`/function/tasks/detail?id=${encodeURIComponent(task.id)}`);
  };

  const handleSelectWorker = (worker: WorkerSearchHit) => {
    navigate(
      `/function/tasks/detail?id=${encodeURIComponent(String(worker.task_id))}&tab=sessions&worker=${encodeURIComponent(String(worker.id))}`,
    );
  };

  const handleSelectFile = (file: FileSearchHit) => {
    if (file.dir) {
      navigate(`/function/workspace?path=${encodeURIComponent(file.path)}`);
    } else {
      const dir = parentDir(file.path);
      const params = new URLSearchParams();
      if (dir) params.set("path", dir);
      params.set("file", file.path);
      navigate(`/function/workspace?${params.toString()}`);
    }
  };

  const trimmed = query.trim();
  const needle = trimmed.toLowerCase();
  const navMatches = React.useMemo(() => {
    if (!trimmed) return recommendations;
    return searchItems.filter((item) => fuzzyMatch(needle, item.label) || fuzzyMatch(needle, item.group));
  }, [trimmed, needle]);

  const hasDataResults = results.tasks.length > 0 || results.workers.length > 0 || results.files.length > 0;
  const hasAnyResults = navMatches.length > 0 || hasDataResults;

  const renderGroups = (items: SearchItem[], leadingSeparator = false) =>
    groupBy(items).map(({ group, items: groupItems }, index) => (
      <React.Fragment key={group}>
        {(index > 0 || leadingSeparator) && <CommandSeparator />}
        <CommandGroup heading={group}>
          {groupItems.map((item) => (
            <CommandItem
              disabled={item.disabled}
              key={`${group}-${item.id}`}
              value={`nav:${group}:${item.id}`}
              onSelect={() => handleSelectNav(item)}
            >
              <span className="flex min-w-0 items-center gap-2">
                {item.icon && <item.icon />}
                <span className="truncate">{item.label}</span>
              </span>
            </CommandItem>
          ))}
        </CommandGroup>
      </React.Fragment>
    ));

  return (
    <>
      <Button
        onClick={() => handleOpenChange(true)}
        variant="link"
        className="px-0! font-normal text-muted-foreground hover:no-underline"
      >
        <Search data-icon="inline-start" />
        {t("Search")}
        <kbd className="inline-flex h-5 select-none items-center gap-1 rounded border bg-muted px-1.5 font-medium text-[10px]">
          <span className="text-xs">⌘</span>J
        </kbd>
      </Button>
      <CommandDialog open={open} onOpenChange={handleOpenChange} className="sm:max-w-xl">
        <Command shouldFilter={false}>
          <CommandInput
            placeholder={t("Search pages, tasks, workers, files…")}
            value={query}
            onValueChange={setQuery}
          />
          <CommandList className="max-h-[420px]">
            {searching && trimmed && (
              <div className="flex items-center gap-2 px-3 py-2 text-muted-foreground text-xs">
                <Loader2Icon className="size-3.5 animate-spin" />
                <span>{t("Searching…")}</span>
              </div>
            )}

            {!searching && trimmed && !hasAnyResults && <CommandEmpty>{t("No results found.")}</CommandEmpty>}

            {trimmed && results.tasks.length > 0 && (
              <CommandGroup heading={t("Tasks")}>
                {results.tasks.map((task) => (
                  <CommandItem
                    key={`task-${task.id}`}
                    value={`task:${task.id}`}
                    onSelect={() => handleSelectTask(task)}
                    className="flex items-center justify-between gap-2"
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <ListTodoIcon className="size-4 shrink-0 text-primary" />
                      <span className="truncate font-medium">{task.name || task.description || `#${task.id}`}</span>
                      <span className="shrink-0 font-mono text-muted-foreground text-xs">#{task.id}</span>
                    </span>
                    <Badge variant="outline" className="shrink-0 text-[10px]">
                      {task.status}
                    </Badge>
                  </CommandItem>
                ))}
              </CommandGroup>
            )}

            {trimmed && results.workers.length > 0 && (
              <>
                {results.tasks.length > 0 && <CommandSeparator />}
                <CommandGroup heading={t("Workers")}>
                  {results.workers.map((worker) => (
                    <CommandItem
                      key={`worker-${worker.id}`}
                      value={`worker:${worker.id}`}
                      onSelect={() => handleSelectWorker(worker)}
                      className="flex items-center justify-between gap-2"
                    >
                      <span className="flex min-w-0 flex-col">
                        <span className="flex min-w-0 items-center gap-2">
                          <BotIcon className="size-4 shrink-0 text-violet-500" />
                          <span className="shrink-0 font-medium">{t("Worker #{id}", { id: worker.id })}</span>
                          {worker.title && <span className="truncate text-muted-foreground">{worker.title}</span>}
                        </span>
                        {worker.task_name && (
                          <span className="truncate pl-6 text-muted-foreground text-xs">
                            #{worker.task_id} · {worker.task_name}
                          </span>
                        )}
                      </span>
                      <Badge variant="outline" className="shrink-0 text-[10px]">
                        {worker.state}
                      </Badge>
                    </CommandItem>
                  ))}
                </CommandGroup>
              </>
            )}

            {trimmed && results.files.length > 0 && (
              <>
                {(results.tasks.length > 0 || results.workers.length > 0) && <CommandSeparator />}
                <CommandGroup heading={t("Workspace")}>
                  {results.files.map((file) => (
                    <CommandItem
                      key={`file-${file.path}`}
                      value={`file:${file.path}`}
                      onSelect={() => handleSelectFile(file)}
                      className="flex items-center justify-between gap-2"
                    >
                      <span className="flex min-w-0 flex-col">
                        <span className="flex min-w-0 items-center gap-2">
                          {file.dir ? (
                            <FolderIcon className="size-4 shrink-0 text-blue-500" />
                          ) : (
                            <FileIcon className="size-4 shrink-0 text-muted-foreground" />
                          )}
                          <span className="truncate font-mono text-xs font-medium">{file.name}</span>
                        </span>
                        <span className="truncate pl-6 font-mono text-muted-foreground text-[11px]">{file.path}</span>
                      </span>
                      {file.dir ? (
                        <Badge variant="secondary" className="shrink-0 text-[10px]">
                          {t("Folder")}
                        </Badge>
                      ) : (
                        <span className="shrink-0 font-mono text-muted-foreground text-[11px]">
                          {formatBytes(file.size)}
                        </span>
                      )}
                    </CommandItem>
                  ))}
                </CommandGroup>
              </>
            )}

            {navMatches.length > 0 && renderGroups(navMatches, Boolean(trimmed && hasDataResults))}
          </CommandList>
        </Command>
      </CommandDialog>
    </>
  );
}
