"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArchiveIcon,
  ArrowLeftIcon,
  BrainIcon,
  CheckIcon,
  CircleAlertIcon,
  FolderOpenIcon,
  PauseIcon,
  PlayIcon,
} from "lucide-react";
import { toast } from "sonner";

import { DreamerSettings } from "@/components/dreamer-settings";
import { ReadErrorNotice } from "@/components/read-error-notice";
import { StatusBadge } from "@/components/status-badge";
import { TaskLLMProfileChain } from "@/components/task-llm-profile-chain";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import {
  Popover,
  PopoverContent,
  PopoverDescription,
  PopoverHeader,
  PopoverTitle,
  PopoverTrigger,
} from "@/components/ui/popover";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useQueryState } from "@/hooks/use-query-state";
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import { OPENED_RECORD, POLL, refreshQueries, writeQueryData } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import { useFreshRead, useReadState } from "@/lib/query/use-fresh-read";
import type { InterceptPendingSummary, LLMProfile, Stats, Task } from "@/lib/types";

import { ScopeApprovalBanner } from "./_components/scope-approval-banner";
import { initTaskLLMControlState, type TaskLLMDraft, taskLLMControlReducer } from "./_state/task-llm-control.reducer";
import { AssetsTab } from "./_tabs/assets-tab";
import { BroadcastTab } from "./_tabs/broadcast-tab";
import { CoverageGraphTab } from "./_tabs/coverage-graph-tab";
import { CredentialsTab } from "./_tabs/credentials-tab";
import { FindingsTab } from "./_tabs/findings-tab";
import { GraphTab } from "./_tabs/graph-tab";
import { InterceptTab } from "./_tabs/intercept-tab";
import { OverviewTab } from "./_tabs/overview-tab";
import { ReportTab } from "./_tabs/report-tab";
import { RetestsTab } from "./_tabs/retests-tab";
import { SessionsTab } from "./_tabs/sessions-tab";

const TABS = [
  { value: "sessions", label: t("Sessions") },
  { value: "overview", label: t("Overview") },
  { value: "graph", label: t("Exploration graph") },
  { value: "broadcast", label: t("Broadcast") },
  { value: "dreamer", label: "Dreamer" },
  { value: "findings", label: t("Findings") },
  { value: "retests", label: t("Retests") },
  { value: "assets", label: t("Test assets") },
  { value: "credentials", label: t("Credentials") },
  { value: "coverage", label: t("Asset coverage") },
  { value: "intercept", label: t("Interception approval") },
  { value: "report", label: t("Report") },
];

const NO_PENDING_INTERCEPTS: InterceptPendingSummary = { total: 0, agents: [] };

function taskProfileIDs(task: Task): string[] {
  if (task.llm_profile_ids && task.llm_profile_ids.length > 0) {
    return task.llm_profile_ids.map(String);
  }
  return task.llm_profile_id ? [String(task.llm_profile_id)] : [];
}

function taskLLMDraft(task: Task): TaskLLMDraft {
  const profileIDs = taskProfileIDs(task);
  return {
    profileIDs,
    rotate: task.llm_rotate ?? false,
    activeProfileID: task.active_llm_profile_id ? String(task.active_llm_profile_id) : (profileIDs[0] ?? ""),
  };
}

function staleStatsPause(task: Task, statsMode: string | undefined) {
  return statsMode === "paused" && task.status === "running" && !task.paused;
}

function withActiveTask(task: Task, stats: Stats | undefined): Task {
  const at = stats?.active_task;
  if (!at) return task;
  return {
    ...task,
    in_flight: at.in_flight,
    goals_total: at.goals_total,
    goals_met: at.goals_met,
    engine_mode: staleStatsPause(task, stats.engine_mode ?? at.engine_mode)
      ? task.engine_mode
      : (stats.engine_mode ?? at.engine_mode),
    paused: at.paused,
  };
}

function TaskLLMControl({
  task,
  profiles,
  readError,
  ready,
  onUpdated,
}: {
  task: Task;
  profiles: LLMProfile[];
  readError: React.ReactNode;
  ready: boolean;
  onUpdated: (taskId: string) => void;
}) {
  const [state, dispatch] = React.useReducer(taskLLMControlReducer, task, (initialTask) =>
    initTaskLLMControlState(taskLLMDraft(initialTask)),
  );
  const { open } = state;
  const { profileIDs, rotate: llmRotate, activeProfileID } = state.draft;
  const popoverContentRef = React.useRef<HTMLDivElement>(null);

  const chain = taskProfileIDs(task);
  const exhausted = task.llm_failover_state === "chain_exhausted";
  // The chain can be edited in any state, terminal included: after the task ends the main agent conversation still uses this chain,
  // and a broken model on it must be replaceable, or a completed task could no longer be interacted with.
  const terminal = ["done", "failed", "timeout"].includes(task.status);
  // A null active profile on an exhausted, non-empty chain is a persisted end
  // cursor. Keep the status display honest; choosing the first profile is only
  // the editor's reset draft and does not mean it is currently active.
  let activeID = chain[0] ?? "";
  if (exhausted) activeID = "";
  if (task.active_llm_profile_id) activeID = String(task.active_llm_profile_id);
  const activeProfile = profiles.find((profile) => profile.id === activeID);
  const currentLabel = exhausted
    ? t("Configuration chain exhausted")
    : task.llm_rotate
      ? t("Worker rotation ({count})", { count: chain.length })
      : (activeProfile?.name ?? (activeID ? t("Config #{id}", { id: activeID }) : t("Follow default config")));
  const activeIndex = chain.indexOf(activeID);
  const backupCount = activeIndex >= 0 ? Math.max(0, chain.length - activeIndex - 1) : 0;
  const currentTitle = [
    currentLabel,
    activeProfile?.model,
    backupCount > 0 ? t("{count} backups", { count: backupCount }) : "",
  ]
    .filter(Boolean)
    .join(" · ");
  let editorDescription = t(
    "Rotation changes apply to new worker intents. Profile changes apply to subsequent LLM calls; in-flight calls keep their provider. Saving resets exhausted profiles.",
  );
  if (terminal) editorDescription = t("The task has ended; changes only affect subsequent main agent conversations.");
  const save = useMutation({
    mutationFn: (v: { taskId: string; profileIDs: number[]; activeProfileID?: number; rotate: boolean }) =>
      api.updateTaskLLMProfiles(v.taskId, v.profileIDs, v.activeProfileID, v.rotate),
    onSuccess: (result, v) => {
      if (result.switch_event) {
        toast.info(result.switch_event.summary, { id: `task-${v.taskId}-llm-${result.switch_event.seq}` });
      } else {
        toast.success(
          result.reopened_intents > 0
            ? t("LLM configs updated and {count} quota-blocked intents reopened", { count: result.reopened_intents })
            : t("LLM configs updated"),
        );
      }
      dispatch({ type: "openChanged", open: false });
      onUpdated(v.taskId);
    },
    onError: (error) => toast.error(t("Update failed: {error}", { error: error.message })),
  });
  const saving = save.isPending;
  let saveLabel = t("Save");
  if (exhausted) saveLabel = t("Save and reset");
  if (saving) saveLabel = t("Saving");

  const draftBase = React.useRef(state.draft);
  React.useEffect(() => {
    const next = taskLLMDraft(task);
    dispatch({ type: "draftRebased", base: draftBase.current, next });
    draftBase.current = next;
  }, [task]);

  const handleOpenChange = (next: boolean) => {
    if (next && !ready) return;
    dispatch({ type: "openChanged", open: next });
    if (next) dispatch({ type: "draftReset", draft: taskLLMDraft(task) });
  };

  return (
    <Popover open={open} onOpenChange={handleOpenChange}>
      <PopoverTrigger asChild>
        <Button
          size="sm"
          variant={exhausted ? "destructive" : "outline"}
          aria-label={t("View or switch the task LLM config")}
          title={currentTitle}
        >
          <BrainIcon data-icon="inline-start" />
          <span className="hidden max-w-36 truncate lg:inline">{currentLabel}</span>
          {!task.llm_rotate && backupCount > 0 && (
            <span className="hidden text-muted-foreground xl:inline">+{backupCount}</span>
          )}
        </Button>
      </PopoverTrigger>
      <PopoverContent ref={popoverContentRef} align="start" className="w-[min(28rem,calc(100vw-2rem))] gap-4 p-4">
        <PopoverHeader>
          <PopoverTitle>
            {task.llm_rotate ? t("Task LLM config chain · Worker rotation on") : t("Task LLM config chain")}
          </PopoverTitle>
          <PopoverDescription>{editorDescription}</PopoverDescription>
        </PopoverHeader>

        {exhausted && (
          <Alert variant="destructive">
            <CircleAlertIcon />
            <AlertTitle>{t("Configuration chain quota exhausted")}</AlertTitle>
            <AlertDescription>
              {task.llm_failover_reason ??
                t("All selected configs were judged to be out of quota. Saving the chain resets the failure state.")}
            </AlertDescription>
          </Alert>
        )}

        {readError}
        <TaskLLMProfileChain
          profiles={profiles}
          value={profileIDs}
          rotate={llmRotate}
          onRotateChange={(rotate) => dispatch({ type: "rotateChanged", rotate })}
          onValueChange={(profileIDs) => dispatch({ type: "profileIDsChanged", profileIDs })}
          activeProfileId={activeProfileID}
          onActiveProfileChange={(next) => dispatch({ type: "activeProfileChanged", activeProfileID: next })}
          inputId="task-llm-profiles"
          disabled={saving}
          portalContainer={popoverContentRef}
        />

        <div className="flex justify-end gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => dispatch({ type: "openChanged", open: false })}
          >
            {t("Close")}
          </Button>
          <Button
            type="button"
            size="sm"
            onClick={() =>
              save.mutate({
                taskId: task.id,
                profileIDs: profileIDs.map(Number),
                activeProfileID: activeProfileID ? Number(activeProfileID) : undefined,
                rotate: llmRotate,
              })
            }
            disabled={saving || !ready}
          >
            {saving && <Spinner data-icon="inline-start" />}
            {saveLabel}
          </Button>
        </div>
      </PopoverContent>
    </Popover>
  );
}

function TaskDetailInner() {
  const id = useSearchParams().get("id") ?? "";
  return <TaskDetail key={id} id={id} />;
}

function TaskDetail({ id }: { id: string }) {
  const router = useRouter();
  const [tab, setTab] = useQueryState(
    "tab",
    "sessions",
    TABS.map((tab) => tab.value),
  );
  const queryClient = useQueryClient();
  const poll = { refetchInterval: 5000, ...POLL };

  const profilesQuery = useQuery({ queryKey: queryKeys.llmProfiles(), queryFn: api.llmProfiles });
  const profiles = profilesQuery.data ?? [];
  const pendingSummary =
    useQuery({
      queryKey: queryKeys.interceptTaskPendingSummary(id),
      queryFn: ({ signal }) => api.interceptTaskPendingSummary(id, signal),
      ...poll,
    }).data ?? NO_PENDING_INTERCEPTS;
  const interceptPendingCount = pendingSummary.total;

  const taskQuery = useQuery({ queryKey: queryKeys.task(id), queryFn: () => api.task(id), ...poll, ...OPENED_RECORD });
  const taskFresh = useFreshRead(queryKeys.task(id));
  const statsQuery = useQuery({ queryKey: queryKeys.stats(id), queryFn: () => api.stats(id), ...poll });
  const loaded = !taskQuery.isPending;
  const taskMissing = taskQuery.error instanceof ApiError && taskQuery.error.status === 404;
  const statsSeen = useReadState(queryKeys.stats(id), { silent: true }).seen;
  const stats = statsQuery.isError || !statsSeen ? undefined : statsQuery.data;
  const task = taskQuery.data && !taskMissing ? withActiveTask(taskQuery.data, stats) : null;
  const paused = task ? task.status === "paused" || !!task.paused : false;

  const reloadTask = (taskId = id) => {
    void refreshQueries(queryClient, { queryKey: queryKeys.task(taskId) });
    void refreshQueries(queryClient, { queryKey: queryKeys.stats(taskId) });
  };

  const applyControl = (result: { paused: boolean; status: string }, taskId = id) => {
    const status = result.status as Task["status"];
    void writeQueryData<Task>(
      queryClient,
      queryKeys.task(taskId),
      (cur) => cur && { ...cur, paused: result.paused, status: status || cur.status },
    );
    void writeQueryData<Stats>(queryClient, queryKeys.stats(taskId), (cur) =>
      cur?.active_task ? { ...cur, active_task: { ...cur.active_task, paused: result.paused } } : cur,
    );
  };

  async function togglePause() {
    if (!taskFresh || (task && ["done", "failed", "timeout"].includes(task.status))) return;
    const next = !paused;
    try {
      applyControl(await api.controlTask(id, next ? "pause" : "resume"));
      toast.success(next ? t("Exploration paused") : t("Exploration resumed"));
    } catch (e) {
      toast.error(t("Operation failed: {error}", { error: (e as Error).message }));
    }
  }

  // resume_planning clears the planner recovery state of a running task; the
  // server turns it into the full resume for a paused one.
  const resumePlanning = useMutation({
    mutationFn: (taskId: string) => api.controlTask(taskId, "resume_planning"),
    onSuccess: (result, taskId) => {
      applyControl(result, taskId);
      toast.success(t("Exploration resumed"));
      reloadTask(taskId);
    },
    onError: (e) => toast.error(t("Operation failed: {error}", { error: e.message })),
  });
  const resumingPlanning = resumePlanning.isPending;

  async function extendTaskTimeout(seconds: number) {
    if (!taskFresh || !task || ["done", "failed", "timeout"].includes(task.status)) return;
    try {
      await api.extendTask(id, seconds);
      toast.success(t("Task extended by +{minutes}m", { minutes: Math.round(seconds / 60) }));
      reloadTask();
    } catch (e) {
      toast.error(t("Extend failed: {error}", { error: (e as Error).message }));
    }
  }

  const archive = useMutation({
    mutationFn: (taskId: string) => api.archiveTask(taskId),
    onSuccess: () => {
      toast.success(t("Task queued for archiving"));
      router.push("/function/tasks");
    },
    onError: (error) => toast.error(t("Archive failed: {error}", { error: error.message })),
  });
  const archiving = archive.isPending || archive.isSuccess;

  function archiveTask() {
    if (!taskFresh || !task || archiving) return;
    archive.mutate(task.id);
  }

  if (!task) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        {taskMissing ? (
          <p className="text-muted-foreground">{t("Task {id} was deleted, archived, or does not exist", { id })}</p>
        ) : loaded ? (
          <ReadErrorNotice error={taskQuery.error} onRetry={() => void taskQuery.refetch()} />
        ) : (
          <p className="text-muted-foreground">{t("Loading…")}</p>
        )}
        {loaded && (
          <Button asChild variant="outline">
            <Link href="/function/tasks">
              <ArrowLeftIcon /> {t("Back to task list")}
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const completed = task.status === "done";
  const terminal = ["done", "failed", "timeout"].includes(task.status);
  const archiveLifecycleEligible = terminal || paused || task.status === "paused";
  const canArchive = archiveLifecycleEligible && !task.archive_blocked_by_task_id;
  let archiveDisabledReason = task.queued
    ? t("Queued tasks must be paused first")
    : t("Running tasks must be paused first");
  if (archiveLifecycleEligible && task.archive_blocked_by_task_id) {
    archiveDisabledReason = t(
      "The task is directly inherited by unarchived task #{id}; archive the dependent task first",
      { id: task.archive_blocked_by_task_id },
    );
  }
  // Planner recovery states worth an operator's eye; a terminal task no longer plans.
  const planning =
    !terminal && task.planning && ["stalled", "retrying", "needs_attention"].includes(task.planning.state)
      ? task.planning
      : null;
  const engineMode = paused ? "paused" : (task.engine_mode ?? "idle");
  let controlVariant: "default" | "secondary" | "outline" = "outline";
  let controlIcon = <PauseIcon data-icon="inline-start" />;
  let controlLabel = t("Pause");
  if (terminal) {
    controlVariant = "secondary";
    controlIcon = <CheckIcon data-icon="inline-start" />;
    controlLabel = completed ? t("Completed") : t("Ended");
  } else if (paused) {
    controlVariant = "default";
    controlIcon = <PlayIcon data-icon="inline-start" />;
    controlLabel = t("Resume");
  }
  const archiveTrigger = (
    <Button
      size="icon-sm"
      variant="ghost"
      disabled={!taskFresh || !canArchive || archiving}
      aria-label={canArchive ? t("Archive task") : archiveDisabledReason}
    >
      {archiving ? <Spinner /> : <ArchiveIcon />}
    </Button>
  );

  return (
    <Tabs value={tab} onValueChange={setTab} className="flex flex-1 flex-col gap-0">
      {/* Top fixed area */}
      <header
        ref={publishHeaderHeight}
        className="sticky top-0 z-10 flex flex-col gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6"
      >
        <div className="flex items-center gap-2">
          <SidebarTrigger className="-ms-1" />
          <Button asChild variant="ghost" size="icon" className="size-7">
            <Link href="/function/tasks">
              <ArrowLeftIcon />
            </Link>
          </Button>
          <h1 className="min-w-0 flex-1 truncate text-sm font-semibold" title={task.name || task.description}>
            {task.name || task.description}
          </h1>
          <code className="hidden rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground sm:inline">
            {task.id}
          </code>
          <Separator orientation="vertical" className="mx-1 hidden h-4 sm:block" />
          <TaskLLMControl
            key={task.id}
            task={task}
            profiles={profiles}
            readError={
              profilesQuery.isError && (
                <ReadErrorNotice error={profilesQuery.error} onRetry={() => void profilesQuery.refetch()} />
              )
            }
            ready={taskFresh}
            onUpdated={reloadTask}
          />
          <StatusBadge domain={terminal ? "task" : "engine"} value={terminal ? task.status : engineMode} dot />
          {planning && (
            <>
              <Tooltip>
                <TooltipTrigger asChild>
                  <span className="inline-flex">
                    <StatusBadge domain="planning" value={planning.state} dot />
                  </span>
                </TooltipTrigger>
                <TooltipContent className="max-w-sm break-words">{planning.reason}</TooltipContent>
              </Tooltip>
              {/* A paused task has the normal resume in the control button. */}
              {!paused && (
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => resumePlanning.mutate(id)}
                  disabled={resumingPlanning || !taskFresh}
                >
                  {resumingPlanning ? <Spinner data-icon="inline-start" /> : <PlayIcon data-icon="inline-start" />}
                  {t("Resume planning")}
                </Button>
              )}
            </>
          )}
          {/* The task's working files live under tasks/<id> in the shared workspace. */}
          <Tooltip>
            <TooltipTrigger asChild>
              <Button asChild size="icon-sm" variant="ghost">
                <Link
                  href={`/function/workspace?path=${encodeURIComponent(`tasks/${task.id}`)}`}
                  aria-label={t("Task files")}
                >
                  <FolderOpenIcon />
                </Link>
              </Button>
            </TooltipTrigger>
            <TooltipContent>{t("Task files")}</TooltipContent>
          </Tooltip>
          {canArchive ? (
            <AlertDialog>
              <AlertDialogTrigger asChild>{archiveTrigger}</AlertDialogTrigger>
              <AlertDialogContent>
                <AlertDialogHeader>
                  <AlertDialogTitle>{t("Archive task #{id}?", { id: task.id })}</AlertDialogTitle>
                  <AlertDialogDescription>
                    {t(
                      'The task graph, related records, exclusive assets and traffic, working files, and LLM history will be compressed into cold storage. Once archiving completes, restore it from the "Archived" tab of the task list.',
                    )}
                  </AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
                  <AlertDialogAction onClick={archiveTask}>{t("Confirm archive")}</AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
          ) : (
            <Tooltip>
              <TooltipTrigger asChild>
                <span className="inline-flex">{archiveTrigger}</span>
              </TooltipTrigger>
              <TooltipContent>{archiveDisabledReason}</TooltipContent>
            </Tooltip>
          )}
          <Button
            size="sm"
            variant="outline"
            onClick={() => void extendTaskTimeout(900)}
            disabled={terminal || !taskFresh}
            title={t("Extend task timeout by 15 minutes")}
          >
            {t("+15m")}
          </Button>
          <Button size="sm" variant={controlVariant} onClick={togglePause} disabled={terminal || !taskFresh}>
            {controlIcon}
            {controlLabel}
          </Button>
        </div>
        <p className="truncate text-xs text-muted-foreground">{task.goal}</p>
        <ScopeApprovalBanner key={id} taskId={id} />
        {/* Tabs */}
        <div className="no-scrollbar min-w-0 overflow-x-auto">
          <TabsList variant="default" className="min-w-max">
            {TABS.map((tabItem) => (
              <TabsTrigger key={tabItem.value} value={tabItem.value}>
                {tabItem.label}
                {tabItem.value === "intercept" && interceptPendingCount > 0 && (
                  <span className="ms-1.5 inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-amber-500 px-1 text-[10px] font-semibold leading-none text-white">
                    {interceptPendingCount > 99 ? "99+" : interceptPendingCount}
                  </span>
                )}
              </TabsTrigger>
            ))}
          </TabsList>
        </div>
      </header>

      {/* Tab content */}
      <div className="flex-1 p-4 lg:p-6">
        <TabsContent value="sessions" className="mt-0">
          <SessionsTab taskId={id} taskPaused={task?.status === "paused"} pendingIntercepts={pendingSummary.agents} />
        </TabsContent>
        <TabsContent value="overview" className="mt-0">
          <OverviewTab taskId={id} />
        </TabsContent>
        <TabsContent value="graph" className="mt-0">
          <GraphTab taskId={id} />
        </TabsContent>
        <TabsContent value="broadcast" className="mt-0">
          <BroadcastTab taskId={id} />
        </TabsContent>
        <TabsContent value="dreamer" className="mt-0">
          <DreamerSettings key={id} taskId={id} />
        </TabsContent>
        <TabsContent value="findings" className="mt-0">
          <FindingsTab taskId={id} />
        </TabsContent>
        <TabsContent value="retests" className="mt-0">
          <RetestsTab key={id} taskId={id} />
        </TabsContent>
        <TabsContent value="assets" className="mt-0">
          <AssetsTab taskId={id} />
        </TabsContent>
        <TabsContent value="credentials" className="mt-0">
          <CredentialsTab taskId={id} />
        </TabsContent>
        <TabsContent value="coverage" className="mt-0">
          <CoverageGraphTab taskId={id} coverageEnabled={task?.coverage_enabled !== false} />
        </TabsContent>
        <TabsContent value="intercept" className="mt-0">
          <InterceptTab taskId={id} />
        </TabsContent>
        <TabsContent value="report" className="mt-0">
          <ReportTab taskId={id} />
        </TabsContent>
      </div>
    </Tabs>
  );
}

// publishHeaderHeight keeps --task-header-h on the page root equal to the header's
// height. The sessions tab sizes its panes from it: the header grows when a banner
// (scope approval) shows, and a fixed reserve pushed the composer below the screen.
function publishHeaderHeight(header: HTMLElement | null) {
  const root = header?.parentElement;
  if (!header || !root) return;
  const apply = () => root.style.setProperty("--task-header-h", `${header.offsetHeight}px`);
  apply();
  const observer = new ResizeObserver(apply);
  observer.observe(header);
  return () => {
    observer.disconnect();
    root.style.removeProperty("--task-header-h");
  };
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function TaskDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <TaskDetailInner />
    </React.Suspense>
  );
}
