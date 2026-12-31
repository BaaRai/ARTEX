"use client";

import * as React from "react";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ActivityIcon,
  AlertTriangleIcon,
  BugIcon,
  CheckIcon,
  ClockIcon,
  CoinsIcon,
  ListChecksIcon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  TargetIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { ReadErrorNotice } from "@/components/read-error-notice";
import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Progress } from "@/components/ui/progress";
import { Switch } from "@/components/ui/switch";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import {
  canSubmitWaiver,
  coveragePct,
  frontierCellKey,
  frontierProgressPct,
  frontierWaiveKey,
  isSameFrontierKey,
  MAX_WAIVER_REASON_LEN,
} from "@/lib/coverage-frontier";
import { formatBytes, formatShortDateTime, formatTokens } from "@/lib/format";
import { POLL, refreshQueries, writeQueryData } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import { useReadState } from "@/lib/query/use-fresh-read";
import { usePendingVariables } from "@/lib/query/use-pending";
import {
  formatScopeRowLabel,
  parseScopePort,
  scopeAddTarget,
  scopeKindSupportsPort,
  splitScopeValuePort,
} from "@/lib/scope-approval";
import { taskAssetTypeLabel } from "@/lib/task-assets";
import {
  egressEntryKey,
  egressRecentLimit,
  newestFirstEgressEntries,
  olderEgressEntriesHidden,
} from "@/lib/task-egress-view";
import type {
  AssetInterceptKind,
  AssetInterceptRule,
  Finding,
  FrontierCell,
  NewAssetType,
  TaskConstraint,
  TaskGoal,
  TaskNode,
  TaskScopeRow,
} from "@/lib/types";

import { initialOverviewTabState, overviewTabReducer } from "../_state/overview-tab.reducer";
import {
  initialTaskInterceptRulesCardState,
  taskInterceptRulesCardReducer,
} from "../_state/task-intercept-rules-card.reducer";

type TaskCoverage = Awaited<ReturnType<typeof api.taskCoverage>>;

const NO_INTENTS: TaskNode[] = [];
const NO_FINDINGS: Finding[] = [];

function errorText(error: unknown, fallback: string): string {
  return error instanceof Error ? error.message : fallback;
}

function explicitScopePort(kind: TaskScopeRow["kind"], value: string, portInput: string): number {
  if (!scopeKindSupportsPort(kind)) return 0;
  const invalid = () => new Error(t("Port must be 1–65535 (or http/https)."));
  let explicit = 0;
  const trimmed = portInput.trim();
  if (trimmed) {
    const parsed = parseScopePort(trimmed);
    if (parsed === null) throw invalid();
    explicit = parsed;
  }
  const split = splitScopeValuePort(kind, value);
  if (!split.ok && split.reason === "invalid_port") throw invalid();
  if (split.ok && split.port > 0 && explicit > 0 && split.port !== explicit) {
    throw new Error(
      t("Value port ({inline}) conflicts with port field ({explicit}).", { inline: split.port, explicit }),
    );
  }
  return explicit;
}

// Cache hit rate = cache read / input (InputTokens already includes the cache_read subset, so the ratio is 0–100%).
function cacheHitRate(cacheRead: number, input: number): string {
  if (input <= 0) return "—";
  return Math.round((cacheRead / input) * 100) + "%";
}

// Display value of one test-scope row: domain / CIDR / company (with :port when pinned).
function scopeValue(row: TaskScopeRow): string {
  const formatted = formatScopeRowLabel(row);
  if (formatted) return formatted;
  if (row.company_id) return row.company_name?.trim() ? row.company_name : t("Company #{id}", { id: row.company_id });
  return "—";
}

const SCOPE_KIND_LABELS: Record<TaskScopeRow["kind"], string> = {
  company: t("Company"),
  root_domain: t("Root domain"),
  subdomain: t("Subdomain"),
  exact_host: t("Exact host"),
  ip: "IP",
  cidr: "CIDR",
  icp: "ICP",
  keyword: t("Keyword"),
};

const SCOPE_SOURCE_LABELS: Record<TaskScopeRow["source"], string> = {
  auto: t("Auto"),
  agent: t("Agent"),
  manual: t("Manual"),
  turbo: t("Turbo"),
};

function StatCard({
  label,
  value,
  sub,
  icon: Icon,
}: {
  label: string;
  value: React.ReactNode;
  sub?: string;
  icon: React.ElementType;
}) {
  return (
    <Card className="gap-1.5">
      <CardHeader className="pb-0">
        <CardDescription className="flex items-center gap-1.5">
          <Icon className="size-3.5" /> {label}
        </CardDescription>
        <CardTitle className="text-2xl tabular-nums">{value}</CardTitle>
      </CardHeader>
      {sub && <CardContent className="text-xs text-muted-foreground">{sub}</CardContent>}
    </Card>
  );
}

const REMOVAL_KEY = ["removeTaskItem"] as const;
type Removal = { task: string } & ({ list: "goals" | "constraints"; id: string } | { list: "scope"; id: number });

function removalQueryKey(task: string, list: Removal["list"]) {
  if (list === "goals") return queryKeys.taskGoals(task);
  return list === "constraints" ? queryKeys.taskConstraints(task) : queryKeys.taskScope(task);
}

export function OverviewTab({ taskId }: { taskId: string }) {
  const [state, dispatch] = React.useReducer(overviewTabReducer, initialOverviewTabState);
  const { rerunning } = state;
  const { cell: waiveCell, reason: waiveReason } = state.frontierWaive;
  const { kind: scopeKind, value: scopeValueInput, port: scopePortInput } = state.scope.form;
  const scopePortAllowed = scopeKindSupportsPort(scopeKind);
  const { text: goalText, vulnclass: goalVuln } = state.goals.form;
  const { id: editingGoalId, text: editText, vulnclass: editVuln } = state.goals.editor;
  // Inline operator-waiver form for a single goal (see waiveGoal below).
  const [goalWaiveId, setGoalWaiveId] = React.useState<string | null>(null);
  const [goalWaiveReason, setGoalWaiveReason] = React.useState("");
  const [goalWaiveBusy, setGoalWaiveBusy] = React.useState(false);
  const [goalWaiveErr, setGoalWaiveErr] = React.useState("");
  const { text: conText, kind: conKind } = state.constraints.form;
  const { id: editingConId, text: editConText, kind: editConKind } = state.constraints.editor;

  const queryClient = useQueryClient();
  const poll = { refetchInterval: 3000, ...POLL };
  const taskQuery = useQuery({ queryKey: queryKeys.task(taskId), queryFn: () => api.task(taskId), ...poll });
  const stats = useQuery({ queryKey: queryKeys.stats(taskId), queryFn: () => api.stats(taskId), ...poll }).data ?? null;
  const intentsQuery = useQuery({ queryKey: queryKeys.intents(taskId), queryFn: () => api.intents(taskId), ...poll });
  const intents = intentsQuery.data ?? NO_INTENTS;
  const intentsSeen = useReadState(queryKeys.intents(taskId), { silent: true }).seen;
  const findingsQuery = useQuery({
    queryKey: queryKeys.findings(taskId),
    queryFn: () => api.findings(taskId),
    ...poll,
  });
  const findings = findingsQuery.data ?? NO_FINDINGS;
  const activeTask = stats?.active_task;
  let task = taskQuery.data ?? null;
  if (task && activeTask) {
    task = {
      ...task,
      in_flight: activeTask.in_flight,
      goals_total: activeTask.goals_total,
      goals_met: activeTask.goals_met,
      engine_mode: stats.engine_mode ?? activeTask.engine_mode,
      paused: activeTask.paused,
    };
  }
  // coverage is independent + may 503 when no asset store — fetch separately so
  // its failure never blocks the others. GET /tasks/{id}/coverage already embeds
  // `frontier` in coverage mode; only fall back to /coverage/frontier if absent.
  const coverage =
    useQuery({ queryKey: queryKeys.taskCoverage(taskId), queryFn: () => api.taskCoverage(taskId), ...poll }).data ??
    null;
  const coverageSeen = useReadState(queryKeys.taskCoverage(taskId), { silent: true }).seen;
  const fallbackEnabled = coverage != null && !coverage.frontier && taskQuery.data?.task_mode === "coverage";
  const fallbackFrontier = useQuery({
    queryKey: queryKeys.taskCoverageFrontier(taskId),
    queryFn: () => api.taskCoverageFrontier(taskId),
    enabled: fallbackEnabled,
    ...poll,
  }).data;
  const fallbackSeen = useReadState(queryKeys.taskCoverageFrontier(taskId), {
    enabled: fallbackEnabled,
    silent: true,
  }).seen;
  const frontier = coverage?.frontier ?? fallbackFrontier ?? null;
  const frontierSeen = coverage?.frontier ? coverageSeen : fallbackSeen;
  const tokensQuery = useQuery({
    queryKey: queryKeys.tokensByModel(taskId),
    queryFn: () => api.tokensByModel(taskId),
    select: (resp) => resp.models,
    ...poll,
  });
  const modelTokens = tokensQuery.data ?? [];
  const pendingRemovals = usePendingVariables<Removal>(REMOVAL_KEY);
  const withoutPending = <T extends { id: string | number }>(list: Removal["list"], rows: T[]) =>
    pendingRemovals.length === 0
      ? rows
      : rows.filter((row) => !pendingRemovals.some((r) => r.task === taskId && r.list === list && r.id === row.id));
  const scopeQuery = useQuery({
    queryKey: queryKeys.taskScope(taskId),
    queryFn: () => api.taskScope(taskId),
    select: (resp) => resp.scope,
  });
  const scope = withoutPending("scope", scopeQuery.data ?? []);
  const goalsQuery = useQuery({
    queryKey: queryKeys.taskGoals(taskId),
    queryFn: () => api.taskGoals(taskId),
    select: (resp) => resp.goals,
    ...poll,
  });
  const goals = withoutPending("goals", goalsQuery.data ?? []);
  const constraintsQuery = useQuery({
    queryKey: queryKeys.taskConstraints(taskId),
    queryFn: () => api.taskConstraints(taskId),
    select: (resp) => resp.constraints,
    ...poll,
  });
  const constraints = withoutPending("constraints", constraintsQuery.data ?? []);

  const goalsRead = useReadState(queryKeys.taskGoals(taskId), { silent: true });
  const goalsFresh = goalsRead.fresh;
  const constraintsRead = useReadState(queryKeys.taskConstraints(taskId), { silent: true });
  const constraintsFresh = constraintsRead.fresh;
  const scopeSeen = useReadState(queryKeys.taskScope(taskId), { silent: true }).seen;

  const goalSave = useMutation({
    mutationFn: ({ task, goal }: { task: string; goal: TaskGoal | null }) =>
      goal
        ? api.updateGoal(task, goal.id, editText.trim(), editVuln.trim() || undefined)
        : api.addGoal(task, goalText.trim(), goalVuln.trim() || undefined),
    onSuccess: (_, { task, goal }) => {
      dispatch({ type: goal ? "goalEditCancelled" : "goalAdded" });
      return refreshQueries(queryClient, { queryKey: queryKeys.taskGoals(task) });
    },
  });
  const goalBusy = goalSave.isPending;
  const goalErr = goalSave.isError
    ? errorText(goalSave.error, goalSave.variables?.goal ? t("Failed to save") : t("Failed to add"))
    : "";

  const addGoal = () => {
    if (!goalText.trim()) return;
    goalSave.mutate({ task: taskId, goal: null });
  };

  const saveEditGoal = (g: TaskGoal) => {
    if (!goalsFresh || !editText.trim()) return;
    goalSave.mutate({ task: taskId, goal: g });
  };

  const removal = useMutation({
    mutationKey: REMOVAL_KEY,
    mutationFn: async (v: Removal) => {
      if (v.list === "scope") await api.deleteTaskScope(v.task, v.id);
      else if (v.list === "goals") await api.deleteGoal(v.task, v.id);
      else await api.deleteConstraint(v.task, v.id);
    },
    onSuccess: (_, { task, list, id }) =>
      writeQueryData<Partial<Record<Removal["list"], { id: string | number }[]>>>(
        queryClient,
        removalQueryKey(task, list),
        (cur) => cur && { ...cur, [list]: cur[list]?.filter((x) => x.id !== id) },
      ),
    onError: (e) => toast.error(t("Delete failed: {error}", { error: e.message })),
    onSettled: (_data, _error, { task, list }) =>
      refreshQueries(queryClient, { queryKey: removalQueryKey(task, list) }),
  });

  const removeGoal = (g: TaskGoal) => {
    if (goalsRead.seen) removal.mutate({ task: taskId, list: "goals", id: g.id });
  };

  // Operator waiver of a single goal. Kept in local state: it is a transient
  // inline form, unlike the add/edit forms the reducer owns.
  const waiveGoal = async (g: TaskGoal) => {
    const reason = goalWaiveReason.trim();
    if (!reason || goalWaiveBusy || !goalsFresh) return;
    const task = taskId;
    setGoalWaiveBusy(true);
    setGoalWaiveErr("");
    try {
      await api.waiveGoal(task, g.id, reason);
      setGoalWaiveId(null);
      setGoalWaiveReason("");
      await refreshQueries(queryClient, { queryKey: queryKeys.taskGoals(task) });
    } catch (e) {
      setGoalWaiveErr(e instanceof Error ? e.message : t("Failed to save"));
    } finally {
      setGoalWaiveBusy(false);
    }
  };

  const constraintSave = useMutation({
    mutationFn: ({ task, constraint }: { task: string; constraint: TaskConstraint | null }) =>
      constraint
        ? api.updateConstraint(task, constraint.id, editConText.trim(), editConKind)
        : api.addConstraint(task, conText.trim(), conKind),
    onSuccess: (_, { task, constraint }) => {
      dispatch({ type: constraint ? "constraintEditCancelled" : "constraintAdded" });
      return refreshQueries(queryClient, { queryKey: queryKeys.taskConstraints(task) });
    },
  });
  const conBusy = constraintSave.isPending;
  const conErr = constraintSave.isError
    ? errorText(constraintSave.error, constraintSave.variables?.constraint ? t("Failed to save") : t("Failed to add"))
    : "";

  const addConstraint = () => {
    if (!conText.trim()) return;
    constraintSave.mutate({ task: taskId, constraint: null });
  };

  const saveEditConstraint = (c: TaskConstraint) => {
    if (!constraintsFresh || !editConText.trim()) return;
    constraintSave.mutate({ task: taskId, constraint: c });
  };

  const removeConstraint = (c: TaskConstraint) => {
    if (constraintsRead.seen) removal.mutate({ task: taskId, list: "constraints", id: c.id });
  };

  const scopeAdd = useMutation({
    mutationFn: async (v: { task: string; kind: typeof scopeKind; value: string; port: string }) => {
      const explicitPort = explicitScopePort(v.kind, v.value, v.port);
      // Read scope first: the banner may have approved a host since this tab
      // loaded, and reusing a stale row would create a second grant because the
      // server's conflict key includes kind and port.
      const current = (await api.taskScope(v.task)).scope;
      const target = scopeAddTarget(v.kind, v.value, current, v.task, explicitPort || undefined);
      return api.addTaskScope(v.task, target.kind, target.value, undefined, target.port);
    },
    onSuccess: (_, v) => {
      if (v.task === taskId) dispatch({ type: "scopeAdded" });
      return refreshQueries(queryClient, { queryKey: queryKeys.taskScope(v.task) });
    },
  });
  const scopeBusy = scopeAdd.isPending;
  const scopeErr = scopeAdd.isError ? errorText(scopeAdd.error, t("Failed to add")) : "";

  const addScope = () => {
    const value = scopeValueInput.trim();
    if (!value) return;
    scopeAdd.mutate({ task: taskId, kind: scopeKind, value, port: scopePortInput });
  };

  const removeScope = (row: TaskScopeRow) => {
    if (scopeSeen) removal.mutate({ task: taskId, list: "scope", id: row.id });
  };

  const reopenIntents = (reopen: (intent: TaskNode) => boolean) =>
    void writeQueryData<TaskNode[]>(queryClient, queryKeys.intents(taskId), (cur) =>
      cur?.map((i) => (reopen(i) ? { ...i, state: "open" } : i)),
    );

  // Re-run one: set back to open (optimistic local state update, 3s poll as backstop); a worker re-claims it and runs from scratch.
  const rerunOne = async (id: string) => {
    dispatch({ type: "rerunMarked", key: id, on: true });
    try {
      await api.rerunIntent(taskId, id);
      reopenIntents((i) => i.id === id);
    } catch {
      // Ignore failures: the next poll still shows blocked and the user can click again
    } finally {
      dispatch({ type: "rerunMarked", key: id, on: false });
    }
  };

  // Re-run all of this task's blocked intents in bulk.
  const rerunAll = async () => {
    dispatch({ type: "rerunMarked", key: "__all__", on: true });
    try {
      await api.rerunBlocked(taskId);
      reopenIntents((i) => i.state === "blocked");
    } catch {
      // ignore
    } finally {
      dispatch({ type: "rerunMarked", key: "__all__", on: false });
    }
  };

  const running = intents.filter((i) => i.state === "running");
  const open = intents.filter((i) => i.state === "open");
  const blocked = intents.filter((i) => i.state === "blocked");
  const taskFindings = findings.filter((f) => f.task_id === taskId);
  const intentCount = (list: TaskNode[]) => (intentsQuery.data ? list.length : "—");
  const findingCount = findingsQuery.data ? taskFindings.length : "—";
  const goalsPct = task?.goals_total ? Math.round(((task.goals_met ?? 0) / task.goals_total) * 100) : 0;
  const frontierPct = frontier ? frontierProgressPct(frontier) : null;
  const assetPct = coverage ? coveragePct(coverage.tested, coverage.denominator) : null;
  const waive = useMutation({
    mutationFn: (v: { task: string; cell: FrontierCell; reason: string }) =>
      api.waiveTaskCoverageFrontier(v.task, [frontierWaiveKey(v.cell)], v.reason),
    onSuccess: (resp, v) => {
      void writeQueryData<TaskCoverage>(queryClient, queryKeys.taskCoverage(v.task), (cur) =>
        cur?.frontier ? { ...cur, frontier: resp.frontier } : cur,
      );
      void writeQueryData(queryClient, queryKeys.taskCoverageFrontier(v.task), resp.frontier);
      if (v.task === taskId) dispatch({ type: "frontierWaiveClosed" });
    },
  });
  const waiveBusy = waive.isPending;
  const waiveErr = waive.error?.message ?? "";
  const submitFrontierWaive = () => {
    if (!waiveCell || !frontierSeen || !canSubmitWaiver(waiveReason)) return;
    waive.mutate({ task: taskId, cell: waiveCell, reason: waiveReason.trim() });
  };
  const openFrontierWaive = (cell: FrontierCell) => {
    waive.reset();
    dispatch({ type: "frontierWaiveOpened", cell });
  };
  // Token totals (across all models) for the card header overview.
  const tokenTotals = modelTokens.reduce(
    (acc, m) => {
      acc.input += m.input_tokens;
      acc.output += m.output_tokens;
      acc.cacheRead += m.cache_read_tokens;
      acc.cacheWrite += m.cache_write_tokens;
      acc.calls += m.calls;
      return acc;
    },
    { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, calls: 0 },
  );

  return (
    <div className="flex flex-col gap-4">
      {/* Original task description and goal (as filled in at creation), pinned at the top for reference. */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <TargetIcon className="size-4 text-primary" /> {t("Task description & goal")}
          </CardTitle>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div className="flex flex-col gap-1.5">
            <div className="text-xs font-medium text-muted-foreground">{t("Description")}</div>
            <p className="text-sm whitespace-pre-wrap break-words">{task?.description?.trim() || "—"}</p>
          </div>
          <div className="flex flex-col gap-1.5">
            <div className="text-xs font-medium text-muted-foreground">{t("Goal")}</div>
            <p className="text-sm whitespace-pre-wrap break-words">{task?.goal?.trim() || "—"}</p>
          </div>
          <div className="flex flex-col gap-1.5 sm:col-span-2">
            <div className="text-xs font-medium text-muted-foreground">{t("Worker memory profile")}</div>
            <div>
              {task?.id === taskId ? (
                <Badge variant={task.worker_memory_profile === "heavy" ? "default" : "secondary"}>
                  {task.worker_memory_profile === "heavy" ? t("Heavy") : t("Standard")}
                </Badge>
              ) : (
                <span className="text-sm text-muted-foreground">—</span>
              )}
            </div>
          </div>
        </CardContent>
      </Card>
      {/* Goal management: view/add/edit/delete this task's exploration goals. Adds and edits notify the planner and revive the task;
          deletes only notify the planner (no revival). A goal = a final deliverable/verifiable outcome, not an attack step or recon action. */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ListChecksIcon className="size-4 text-primary" /> {t("Goal management")}
            <span className="text-muted-foreground text-xs font-normal">
              {t("(final verifiable goals, {count} in total; adds/edits notify the planner and revive the task)", {
                count: goals.length,
              })}
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {/* Add form */}
          <div className="flex flex-wrap items-center gap-2">
            <Input
              className="h-7 min-w-56 flex-1 text-sm"
              placeholder={t("Add a goal, e.g. 'gain unauthorized access with an admin account'")}
              value={goalText}
              onChange={(e) => dispatch({ type: "goalFormChanged", patch: { text: e.target.value } })}
              onKeyDown={(e) => {
                if (e.key === "Enter") addGoal();
              }}
              disabled={goalBusy}
            />
            <Input
              className="h-7 w-32 text-sm"
              placeholder={t("Vulnerability class (optional)")}
              value={goalVuln}
              onChange={(e) => dispatch({ type: "goalFormChanged", patch: { vulnclass: e.target.value } })}
              onKeyDown={(e) => {
                if (e.key === "Enter") addGoal();
              }}
              disabled={goalBusy}
            />
            <Button size="sm" variant="outline" disabled={goalBusy || !goalText.trim()} onClick={() => addGoal()}>
              <PlusIcon className="size-3.5" /> {t("Add")}
            </Button>
            {goalErr && <span className="text-xs text-red-500">{goalErr}</span>}
          </div>
          {/* Goal list */}
          {goalsQuery.isError && <ReadErrorNotice error={goalsQuery.error} onRetry={() => void goalsQuery.refetch()} />}
          {goals.length > 0 ? (
            <div className="flex flex-col gap-1.5">
              {goals.map((g) =>
                goalWaiveId === g.id ? (
                  <div key={g.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5">
                    <Input
                      className="h-7 flex-1 text-sm"
                      maxLength={MAX_WAIVER_REASON_LEN}
                      placeholder={t("Reason for waiving (required, max 500 chars)")}
                      value={goalWaiveReason}
                      disabled={goalWaiveBusy}
                      onChange={(e) => setGoalWaiveReason(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && canSubmitWaiver(goalWaiveReason)) void waiveGoal(g);
                        if (e.key === "Escape") setGoalWaiveId(null);
                      }}
                      autoFocus
                    />
                    <Button
                      size="sm"
                      className="h-7 px-2.5 text-xs"
                      disabled={goalWaiveBusy || !goalsFresh || !canSubmitWaiver(goalWaiveReason)}
                      onClick={() => void waiveGoal(g)}
                    >
                      {t("Confirm waive")}
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 px-2 text-xs"
                      disabled={goalWaiveBusy}
                      onClick={() => setGoalWaiveId(null)}
                    >
                      {t("Cancel")}
                    </Button>
                    {goalWaiveErr && <span className="text-xs text-red-500">{goalWaiveErr}</span>}
                  </div>
                ) : editingGoalId === g.id ? (
                  <div key={g.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5">
                    <Input
                      className="h-7 min-w-56 flex-1 text-sm"
                      value={editText}
                      onChange={(e) => dispatch({ type: "goalEditorChanged", patch: { text: e.target.value } })}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") saveEditGoal(g);
                        if (e.key === "Escape") dispatch({ type: "goalEditCancelled" });
                      }}
                      disabled={goalBusy}
                      autoFocus
                    />
                    <Input
                      className="h-7 w-32 text-sm"
                      placeholder={t("Vulnerability class (optional)")}
                      value={editVuln}
                      onChange={(e) => dispatch({ type: "goalEditorChanged", patch: { vulnclass: e.target.value } })}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") saveEditGoal(g);
                        if (e.key === "Escape") dispatch({ type: "goalEditCancelled" });
                      }}
                      disabled={goalBusy}
                    />
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={goalBusy || !goalsFresh || !editText.trim()}
                      onClick={() => saveEditGoal(g)}
                    >
                      <CheckIcon className="size-3.5 text-emerald-500" />
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={goalBusy}
                      onClick={() => dispatch({ type: "goalEditCancelled" })}
                    >
                      <XIcon className="size-3.5" />
                    </Button>
                  </div>
                ) : (
                  <div key={g.id} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
                    <StatusBadge domain="goal" value={g.state} />
                    <span className="min-w-0 flex-1 break-words">{g.text}</span>
                    {g.vulnclass && (
                      <span className="bg-muted text-muted-foreground shrink-0 rounded px-1.5 py-0.5 text-xs">
                        {g.vulnclass}
                      </span>
                    )}
                    {g.state === "abandoned" && (g.waiver_reason || g.waived_by || g.waived_at) && (
                      <span
                        className="text-muted-foreground max-w-64 shrink-0 truncate text-xs"
                        title={[g.waiver_reason, g.waived_by, g.waived_at].filter(Boolean).join(" · ")}
                      >
                        {g.waiver_reason ? `${t("Abandoned")}: ${g.waiver_reason}` : t("Abandoned")}
                        {g.waived_by ? ` — ${g.waived_by}` : ""}
                        {g.waived_at ? `, ${g.waived_at}` : ""}
                      </span>
                    )}
                    {g.state === "open" && (
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-6 shrink-0 px-1.5"
                        disabled={goalBusy || !goalsFresh}
                        title={t("Waive")}
                        onClick={() => {
                          setGoalWaiveId(g.id);
                          setGoalWaiveReason("");
                          setGoalWaiveErr("");
                        }}
                      >
                        <ShieldCheckIcon className="size-3.5 text-amber-500" />
                      </Button>
                    )}
                    {g.state === "open" && (
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-6 shrink-0 px-1.5"
                        disabled={goalBusy || !goalsFresh}
                        onClick={() => dispatch({ type: "goalEditStarted", goal: g })}
                      >
                        <PencilIcon className="size-3.5" />
                      </Button>
                    )}
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={goalBusy || !goalsRead.seen}
                      onClick={() => removeGoal(g)}
                    >
                      <Trash2Icon className="size-3.5 text-red-500" />
                    </Button>
                  </div>
                ),
              )}
            </div>
          ) : goalsQuery.isSuccess ? (
            <p className="text-muted-foreground text-sm">
              {t(
                "No goals yet. Once added, the planner dispatches exploration intents from them and judges completion.",
              )}
            </p>
          ) : null}
        </CardContent>
      </Card>
      {/* Operation constraints: allow / deny. Constraints are injected into the planner/worker system prompt at the next
          planning round to bound exploration (injection can be toggled per planner/worker in system settings). Changes do not interrupt
          immediately; the next planning round picks them up naturally. */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldAlertIcon className="size-4 text-amber-500" /> {t("Operation constraints")}
            <span className="text-muted-foreground text-xs font-normal">
              {t(
                "(bounds planner/worker exploration, {count} in total; changes take effect at the next planning round)",
                { count: constraints.length },
              )}
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {/* Add form */}
          <div className="flex flex-wrap items-center gap-2">
            <NativeSelect
              size="sm"
              value={conKind}
              onChange={(e) =>
                dispatch({ type: "constraintFormChanged", patch: { kind: e.target.value as TaskConstraint["kind"] } })
              }
            >
              <NativeSelectOption value="deny">{t("Deny")}</NativeSelectOption>
              <NativeSelectOption value="allow">{t("Allow")}</NativeSelectOption>
            </NativeSelect>
            <Input
              className="h-7 min-w-56 flex-1 text-sm"
              placeholder={t("One operation constraint, e.g. 'test only the current port, do not scan other ports'")}
              value={conText}
              onChange={(e) => dispatch({ type: "constraintFormChanged", patch: { text: e.target.value } })}
              onKeyDown={(e) => {
                if (e.key === "Enter") addConstraint();
              }}
              disabled={conBusy}
            />
            <Button size="sm" variant="outline" disabled={conBusy || !conText.trim()} onClick={() => addConstraint()}>
              <PlusIcon className="size-3.5" /> {t("Add")}
            </Button>
            {conErr && <span className="text-xs text-red-500">{conErr}</span>}
          </div>
          {/* Constraint list */}
          {constraintsQuery.isError && (
            <ReadErrorNotice error={constraintsQuery.error} onRetry={() => void constraintsQuery.refetch()} />
          )}
          {constraints.length > 0 ? (
            <div className="flex flex-col gap-1.5">
              {constraints.map((c) =>
                editingConId === c.id ? (
                  <div key={c.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5">
                    <NativeSelect
                      size="sm"
                      value={editConKind}
                      onChange={(e) =>
                        dispatch({
                          type: "constraintEditorChanged",
                          patch: { kind: e.target.value as TaskConstraint["kind"] },
                        })
                      }
                    >
                      <NativeSelectOption value="deny">{t("Deny")}</NativeSelectOption>
                      <NativeSelectOption value="allow">{t("Allow")}</NativeSelectOption>
                    </NativeSelect>
                    <Input
                      className="h-7 min-w-56 flex-1 text-sm"
                      value={editConText}
                      onChange={(e) => dispatch({ type: "constraintEditorChanged", patch: { text: e.target.value } })}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") saveEditConstraint(c);
                        if (e.key === "Escape") dispatch({ type: "constraintEditCancelled" });
                      }}
                      disabled={conBusy}
                      autoFocus
                    />
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={conBusy || !constraintsFresh || !editConText.trim()}
                      onClick={() => saveEditConstraint(c)}
                    >
                      <CheckIcon className="size-3.5 text-emerald-500" />
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={conBusy}
                      onClick={() => dispatch({ type: "constraintEditCancelled" })}
                    >
                      <XIcon className="size-3.5" />
                    </Button>
                  </div>
                ) : (
                  <div key={c.id} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
                    <span
                      className={`shrink-0 rounded px-1.5 py-0.5 text-xs ${
                        c.kind === "allow"
                          ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                          : "bg-red-500/15 text-red-600 dark:text-red-400"
                      }`}
                    >
                      {c.kind === "allow" ? t("Allow") : t("Deny")}
                    </span>
                    <span className="min-w-0 flex-1 break-words">{c.text}</span>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={conBusy || !constraintsFresh}
                      onClick={() => dispatch({ type: "constraintEditStarted", constraint: c })}
                    >
                      <PencilIcon className="size-3.5" />
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={conBusy || !constraintsRead.seen}
                      onClick={() => removeConstraint(c)}
                    >
                      <Trash2Icon className="size-3.5 text-red-500" />
                    </Button>
                  </div>
                ),
              )}
            </div>
          ) : constraintsQuery.isSuccess ? (
            <p className="text-muted-foreground text-sm">
              {t(
                "No operation constraints yet. They are extracted automatically from the description/goal at task creation; you can also add, edit, or delete them here to bound which operations are allowed/denied.",
              )}
            </p>
          ) : null}
        </CardContent>
      </Card>
      <TaskInterceptRulesCard taskId={taskId} />
      {task?.task_mode === "coverage" && frontier && (
        <Card>
          <CardHeader>
            <CardTitle className="flex flex-wrap items-center gap-2 text-base">
              <TargetIcon className="size-4 text-sky-500" /> {t("Coverage frontier")}
              <Badge variant="secondary">{t("Coverage mode")}</Badge>
              {frontier.coverage_profile && <Badge variant="outline">{frontier.coverage_profile}</Badge>}
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex flex-wrap items-baseline gap-3">
              <span className="text-2xl font-semibold tabular-nums">
                {frontierPct != null ? `${frontierPct}%` : "—"}
              </span>
              <span className="text-muted-foreground text-sm tabular-nums">
                {t("Closed {closed} / {total}", {
                  closed: Math.max(0, frontier.total_count - frontier.open_count),
                  total: frontier.total_count,
                })}
              </span>
              <span className="text-muted-foreground text-xs tabular-nums">
                {t("Open: {open}", { open: frontier.open_count })}
              </span>
            </div>
            {frontierPct != null && <Progress value={frontierPct} />}
            {frontier.capped && (
              <p className="flex items-center gap-1.5 text-xs text-amber-600 dark:text-amber-400">
                <AlertTriangleIcon className="size-3.5 shrink-0" />
                {t("Frontier cell cap reached; additional surfaces may not be tracked.")}
              </p>
            )}
            {Object.keys(frontier.counts_by_state ?? {}).length > 0 && (
              <div className="flex flex-wrap gap-1.5 text-xs">
                {Object.entries(frontier.counts_by_state).map(([st, count]) => (
                  <span key={st} className="bg-muted rounded px-1.5 py-0.5">
                    <span className="text-muted-foreground">{st}</span>{" "}
                    <span className="tabular-nums font-medium">{count}</span>
                  </span>
                ))}
              </div>
            )}
            {frontier.top_uncovered.length > 0 ? (
              <div className="flex flex-col gap-2">
                <span className="text-xs font-medium">{t("Top uncovered blind spots")}</span>
                <div className="flex flex-col gap-1.5">
                  {frontier.top_uncovered.map((cell) => {
                    const key = frontierCellKey(cell);
                    const selected = isSameFrontierKey(waiveCell, cell);
                    return (
                      <div key={key} className="flex flex-col gap-2 rounded-md border px-2.5 py-1.5 text-xs">
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge variant="outline" className="font-mono text-[11px]">
                            {cell.risk_area}
                          </Badge>
                          <code className="min-w-0 flex-1 truncate font-mono">{cell.surface}</code>
                          {cell.vector && (
                            <span className="bg-muted text-muted-foreground rounded px-1.5 py-0.5 font-mono">
                              vector={cell.vector}
                            </span>
                          )}
                          {cell.actor && (
                            <span className="bg-muted text-muted-foreground rounded px-1.5 py-0.5 font-mono">
                              actor={cell.actor}
                            </span>
                          )}
                          {cell.requires_device && (
                            <Badge variant="secondary" className="font-mono text-[11px]">
                              device
                            </Badge>
                          )}
                          <span className="text-muted-foreground">{cell.state}</span>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            className="h-6 px-2 text-xs"
                            disabled={waiveBusy || !frontierSeen}
                            onClick={() => openFrontierWaive(cell)}
                          >
                            {t("Waive")}
                          </Button>
                        </div>
                        {selected && (
                          <div className="flex flex-col gap-2 border-t pt-2">
                            <span className="font-medium">{t("Waive frontier cell")}</span>
                            <div className="flex flex-wrap items-center gap-2">
                              <Input
                                className="h-7 flex-1 text-xs"
                                maxLength={MAX_WAIVER_REASON_LEN}
                                placeholder={t("Reason for waiving (required, max 500 chars)")}
                                value={waiveReason}
                                disabled={waiveBusy}
                                onChange={(e) =>
                                  dispatch({ type: "frontierWaiveReasonChanged", reason: e.target.value })
                                }
                                onKeyDown={(e) => {
                                  if (e.key === "Enter" && canSubmitWaiver(waiveReason)) submitFrontierWaive();
                                  if (e.key === "Escape") dispatch({ type: "frontierWaiveClosed" });
                                }}
                              />
                              <Button
                                type="button"
                                size="sm"
                                className="h-7 px-2.5 text-xs"
                                disabled={waiveBusy || !canSubmitWaiver(waiveReason)}
                                onClick={() => submitFrontierWaive()}
                              >
                                {t("Confirm waive")}
                              </Button>
                              <Button
                                type="button"
                                size="sm"
                                variant="ghost"
                                className="h-7 px-2 text-xs"
                                disabled={waiveBusy}
                                onClick={() => dispatch({ type: "frontierWaiveClosed" })}
                              >
                                {t("Cancel")}
                              </Button>
                            </div>
                            {waiveErr && <p className="text-xs text-red-500">{waiveErr}</p>}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            ) : (
              <p className="text-muted-foreground text-xs">{t("All tracked frontier cells are covered or waived.")}</p>
            )}
          </CardContent>
        </Card>
      )}
      {coverage && coverage.enabled && (coverage.scope_rows > 0 || (coverage.gaps?.length ?? 0) > 0) && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <TargetIcon className="size-4 text-emerald-500" /> {t("Asset test coverage")}
              <span className="text-muted-foreground text-xs font-normal">
                {t("(rough estimate, for reference only)")}
              </span>
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-baseline gap-3">
              <span className="text-2xl font-semibold tabular-nums">{assetPct != null ? `${assetPct}%` : "—"}</span>
              <span className="text-muted-foreground text-sm">
                {t("Tested {tested} / in scope {total}", { tested: coverage.tested, total: coverage.denominator })}
              </span>
            </div>
            {assetPct != null && <Progress value={assetPct} />}
            {coverage.by_type.length > 0 && (
              <div className="flex flex-wrap gap-1.5 text-xs">
                {coverage.by_type.map((b) => (
                  <span key={b.type} className="bg-muted rounded px-1.5 py-0.5">
                    <span className="text-muted-foreground">
                      {(taskAssetTypeLabel as (x: NewAssetType) => string | undefined)(b.type as NewAssetType) ||
                        b.type}
                    </span>{" "}
                    <span className="tabular-nums font-medium">
                      {b.tested}/{b.total}
                    </span>
                  </span>
                ))}
              </div>
            )}
            {coverage.completeness && !coverage.completeness.complete && (
              <p className="text-muted-foreground text-xs">{coverage.completeness.caveat}</p>
            )}
            {coverage.gaps && (
              <div className="text-xs">
                <span className="font-medium">{t("Coverage gaps: {count}", { count: coverage.gaps.length })}</span>
                <ul className="text-muted-foreground mt-1 list-disc ps-4">
                  {coverage.gaps.map((g, i) => (
                    <li key={i}>
                      {t(g.kind)} {g.surface ? g.surface + " " : ""}
                      {g.risk_area}
                      {g.vector ? ` [vector=${g.vector}]` : ""}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </CardContent>
        </Card>
      )}
      {/* LLM token usage: grouped by model, data from llm_records (requires LLM recording enabled). */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <CoinsIcon className="size-4 text-amber-500" /> {t("LLM token usage")}
            <span className="text-muted-foreground text-xs font-normal">
              {tokenTotals.calls > 0
                ? t("(per model, {count} calls in total)", { count: tokenTotals.calls })
                : t("(per model)")}
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {tokensQuery.isError && (
            <ReadErrorNotice error={tokensQuery.error} onRetry={() => void tokensQuery.refetch()} />
          )}
          {modelTokens.length > 0 ? (
            <>
              {/* Totals overview */}
              <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1 text-sm">
                <span className="tabular-nums">
                  <span className="text-muted-foreground">{t("Input")} </span>
                  <span className="font-semibold">{formatTokens(tokenTotals.input)}</span>
                </span>
                <span className="tabular-nums">
                  <span className="text-muted-foreground">{t("Output")} </span>
                  <span className="font-semibold">{formatTokens(tokenTotals.output)}</span>
                </span>
                <span className="tabular-nums">
                  <span className="text-muted-foreground">{t("Cache read")} </span>
                  <span className="font-semibold">{formatTokens(tokenTotals.cacheRead)}</span>
                </span>
                <span className="tabular-nums">
                  <span className="text-muted-foreground">{t("Cache hit rate")} </span>
                  <span className="font-semibold text-emerald-500">
                    {cacheHitRate(tokenTotals.cacheRead, tokenTotals.input)}
                  </span>
                </span>
              </div>
              {/* Per-model detail table */}
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="text-muted-foreground border-b text-start text-xs">
                      <th className="py-1.5 pe-3 font-medium">{t("Model")}</th>
                      <th className="py-1.5 pe-3 text-end font-medium">{t("Calls")}</th>
                      <th className="py-1.5 pe-3 text-end font-medium">{t("Input")}</th>
                      <th className="py-1.5 pe-3 text-end font-medium">{t("Output")}</th>
                      <th className="py-1.5 pe-3 text-end font-medium">{t("Cache read")}</th>
                      <th className="py-1.5 text-end font-medium">{t("Hit rate")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {modelTokens.map((m) => (
                      <tr key={m.model} className="border-b last:border-0">
                        <td className="max-w-[16rem] truncate py-1.5 pe-3 font-mono text-xs" title={m.model}>
                          {m.model}
                        </td>
                        <td className="py-1.5 pe-3 text-end tabular-nums">{m.calls}</td>
                        <td className="py-1.5 pe-3 text-end tabular-nums">{formatTokens(m.input_tokens)}</td>
                        <td className="py-1.5 pe-3 text-end tabular-nums">{formatTokens(m.output_tokens)}</td>
                        <td className="py-1.5 pe-3 text-end tabular-nums">{formatTokens(m.cache_read_tokens)}</td>
                        <td className="py-1.5 text-end tabular-nums text-emerald-500">
                          {cacheHitRate(m.cache_read_tokens, m.input_tokens)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          ) : (
            tokensQuery.data && (
              <p className="text-muted-foreground text-sm">
                {t("No LLM usage yet (the task has made no calls, or records are still being written).")}
              </p>
            )
          )}
        </CardContent>
      </Card>
      {/* Test scope: coverage denominator (only approved entries grant egress); can be edited manually. */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheckIcon className="size-4 text-emerald-500" /> {t("Test scope")}
            <span className="text-muted-foreground text-xs font-normal">
              {t("(coverage scope; only approved entries grant worker egress, {count} in total)", {
                count: scope.length,
              })}
            </span>
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {/* Add form */}
          <div className="flex flex-wrap items-center gap-2">
            <NativeSelect
              size="sm"
              value={scopeKind}
              onChange={(e) =>
                dispatch({ type: "scopeFormChanged", patch: { kind: e.target.value as TaskScopeRow["kind"] } })
              }
            >
              <NativeSelectOption value="root_domain">{t("Root domain")}</NativeSelectOption>
              <NativeSelectOption value="subdomain">{t("Subdomain")}</NativeSelectOption>
              <NativeSelectOption value="exact_host">{t("Exact host")}</NativeSelectOption>
              <NativeSelectOption value="ip">IP</NativeSelectOption>
              <NativeSelectOption value="cidr">CIDR</NativeSelectOption>
              <NativeSelectOption value="icp">ICP</NativeSelectOption>
              <NativeSelectOption value="keyword">{t("Keyword")}</NativeSelectOption>
              <NativeSelectOption value="company">{t("Company")}</NativeSelectOption>
            </NativeSelect>
            <Input
              className="h-7 w-60 text-sm"
              placeholder={
                scopeKind === "company"
                  ? t("Company name or id")
                  : scopeKind === "ip" || scopeKind === "cidr"
                    ? t("e.g. 10.0.0.1:8080 or 10.0.0.0/24:443")
                    : scopeKind === "icp"
                      ? t("e.g. Beijing ICP No.12345678-1")
                      : scopeKind === "keyword"
                        ? t("e.g. a company-name keyword")
                        : t("e.g. example.com or example.com:8443")
              }
              value={scopeValueInput}
              onChange={(e) => dispatch({ type: "scopeFormChanged", patch: { value: e.target.value } })}
              onKeyDown={(e) => {
                if (e.key === "Enter") addScope();
              }}
              disabled={scopeBusy}
            />
            {scopePortAllowed ? (
              <Input
                className="h-7 w-28 text-sm"
                inputMode="numeric"
                aria-label={t("Port (optional)")}
                placeholder={t("Port (optional)")}
                value={scopePortInput}
                onChange={(e) => dispatch({ type: "scopeFormChanged", patch: { port: e.target.value } })}
                onKeyDown={(e) => {
                  if (e.key === "Enter") void addScope();
                }}
                disabled={scopeBusy}
              />
            ) : null}
            <Button
              size="sm"
              variant="outline"
              disabled={scopeBusy || !scopeValueInput.trim()}
              onClick={() => addScope()}
            >
              <PlusIcon className="size-3.5" /> {t("Add")}
            </Button>
            {scopeErr && <span className="text-xs text-red-500">{scopeErr}</span>}
          </div>
          {/* Scope list */}
          {scopeQuery.isError && <ReadErrorNotice error={scopeQuery.error} onRetry={() => void scopeQuery.refetch()} />}
          {scope.length > 0 ? (
            <div className="flex flex-col gap-1.5">
              {scope.map((row) => (
                <div key={row.id} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
                  <span className="bg-muted text-muted-foreground shrink-0 rounded px-1.5 py-0.5 text-xs">
                    {SCOPE_KIND_LABELS[row.kind] ?? row.kind}
                  </span>
                  <span className="min-w-0 flex-1 truncate font-mono text-xs">{scopeValue(row)}</span>
                  {row.port && row.port > 0 ? (
                    <Badge variant="outline" className="shrink-0 font-mono text-xs">
                      {t("Port {port}", { port: row.port })}
                    </Badge>
                  ) : null}
                  <span className="text-muted-foreground shrink-0 text-xs">{SCOPE_SOURCE_LABELS[row.source]}</span>
                  {row.task_id.toString() === taskId ? (
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 px-1.5"
                      disabled={!scopeSeen}
                      onClick={() => removeScope(row)}
                    >
                      <Trash2Icon className="size-3.5 text-red-500" />
                    </Button>
                  ) : (
                    <span className="text-muted-foreground shrink-0 text-xs">{t("Inherited")}</span>
                  )}
                </div>
              ))}
            </div>
          ) : scopeQuery.isSuccess ? (
            <p className="text-muted-foreground text-sm">
              {t("No test scope yet; once added it serves as the asset coverage denominator.")}
            </p>
          ) : null}
        </CardContent>
      </Card>
      {/* Egress: what the per-task proxy enforces and its recent decisions */}
      <TaskEgressCard taskId={taskId} />
      {/* World model: renders nothing while the optional feature is off and has recorded nothing */}
      <TaskJepaCard taskId={taskId} />
      {/* Heartbeat */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ActivityIcon className="size-4 text-blue-500" /> {t("Heartbeat")}
          </CardTitle>
        </CardHeader>
        <CardContent className="grid grid-cols-2 gap-4 sm:grid-cols-4">
          <div>
            <div className="text-xs text-muted-foreground">{t("Engine state")}</div>
            <StatusBadge
              domain="engine"
              value={stats?.engine_mode ?? task?.engine_mode ?? "idle"}
              dot
              className="mt-1"
            />
          </div>
          <div>
            <div className="text-xs text-muted-foreground">{t("Running workers")}</div>
            <div className="mt-1 text-lg font-semibold tabular-nums">{running.length}</div>
          </div>
          <div>
            <div className="text-xs text-muted-foreground">{t("Last activity")}</div>
            <div className="mt-1 inline-flex items-center gap-1 text-sm">
              <ClockIcon className="size-3.5" />
              {task?.last_activity ? new Date(task.last_activity).toLocaleTimeString(intlLocale) : "—"}
            </div>
          </div>
          <div>
            <div className="text-xs text-muted-foreground">
              {t("Goals {met}/{total}", { met: task?.goals_met ?? 0, total: task?.goals_total ?? 0 })}
            </div>
            <Progress value={goalsPct} className="mt-2" />
          </div>
          {task?.completed_unix && task.completed_unix > 0 ? (
            <div>
              <div className="text-xs text-muted-foreground">{t("Completed at")}</div>
              <div className="mt-1 inline-flex items-center gap-1 text-sm">
                <ClockIcon className="size-3.5" />
                {new Date(task.completed_unix * 1000).toLocaleString(intlLocale)}
              </div>
            </div>
          ) : null}
        </CardContent>
      </Card>

      {/* Work set */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <TargetIcon className="size-4" /> {t("Running intents")}
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            {intentsQuery.isError && (
              <ReadErrorNotice error={intentsQuery.error} onRetry={() => void intentsQuery.refetch()} />
            )}
            {running.slice(0, 6).map((i) => (
              <div key={i.id} className="flex items-center gap-2 text-sm">
                <StatusBadge domain="intent" value={i.state} />
                <span className="min-w-0 flex-1 truncate">{i.payload}</span>
              </div>
            ))}
            {intentsQuery.data && running.length === 0 && (
              <p className="text-sm text-muted-foreground">{t("No running intents")}</p>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <AlertTriangleIcon className="size-4 text-amber-500" /> {t("Needs attention")}
            </CardTitle>
          </CardHeader>
          <CardContent className="grid grid-cols-2 gap-3 text-sm">
            <div>
              <div className="text-2xl font-semibold tabular-nums text-red-600">{findingCount}</div>
              <div className="text-xs text-muted-foreground">{t("Confirmed vulnerabilities")}</div>
            </div>
            <div>
              <div className="text-2xl font-semibold tabular-nums text-blue-600">{intentCount(running)}</div>
              <div className="text-xs text-muted-foreground">{t("Running")}</div>
            </div>
            <div>
              <div className="text-2xl font-semibold tabular-nums">{intentCount(open)}</div>
              <div className="text-xs text-muted-foreground">{t("frontier open")}</div>
            </div>
            <div>
              <div className="text-2xl font-semibold tabular-nums text-red-600">{intentCount(blocked)}</div>
              <div className="text-xs text-muted-foreground">{t("Blocked intents")}</div>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <BugIcon className="size-4 text-red-500" /> {t("Recent findings")}
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            {findingsQuery.isError && (
              <ReadErrorNotice error={findingsQuery.error} onRetry={() => void findingsQuery.refetch()} />
            )}
            {taskFindings.slice(0, 6).map((f) => (
              <div key={f.id} className="flex items-center gap-2 text-sm">
                <StatusBadge domain="severity" value={f.severity} dot />
                <span className="min-w-0 flex-1 truncate">{f.summary}</span>
              </div>
            ))}
            {findingsQuery.data && taskFindings.length === 0 && (
              <p className="text-sm text-muted-foreground">{t("No findings yet")}</p>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Blocked intents — errored/blocked intents (e.g. LLM network issues) that can be re-run in one click: set back to open,
          a worker re-claims and re-runs from scratch (data already written to the graph is kept); a terminal/paused task is revived automatically. */}
      {blocked.length > 0 && (
        <Card className="border-red-500/30">
          <CardHeader className="flex-row items-center justify-between gap-2 space-y-0">
            <CardTitle className="flex items-center gap-2 text-sm">
              <AlertTriangleIcon className="size-4 text-red-500" /> {t("Blocked/errored intents")}
              <span className="text-xs font-normal text-muted-foreground">
                {t("({count} in total, re-runnable)", { count: blocked.length })}
              </span>
            </CardTitle>
            <Button
              size="sm"
              variant="outline"
              disabled={rerunning.has("__all__") || !intentsSeen}
              onClick={() => void rerunAll()}
            >
              <RefreshCwIcon className={`size-3.5 ${rerunning.has("__all__") ? "animate-spin" : ""}`} />
              {t("Re-run all")}
            </Button>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            {blocked.slice(0, 20).map((i) => (
              <div key={i.id} className="flex items-center gap-2 text-sm">
                <StatusBadge domain="intent" value={i.state} />
                <span className="min-w-0 flex-1 truncate">{i.payload}</span>
                <Button
                  size="sm"
                  variant="ghost"
                  className="h-7 shrink-0 px-2 text-xs"
                  disabled={rerunning.has(i.id) || !intentsSeen}
                  onClick={() => void rerunOne(i.id)}
                >
                  <RefreshCwIcon className={`size-3 ${rerunning.has(i.id) ? "animate-spin" : ""}`} />
                  {t("Re-run")}
                </Button>
              </div>
            ))}
            {blocked.length > 20 && (
              <p className="text-xs text-muted-foreground">
                {t('Only the first 20 are shown; click "Re-run all" to handle the remaining {count}.', {
                  count: blocked.length - 20,
                })}
              </p>
            )}
          </CardContent>
        </Card>
      )}

      {/* Stat cards */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-3">
        <StatCard label={t("Open intents")} value={intentCount(open)} icon={ShieldCheckIcon} sub={t("frontier open")} />
        <StatCard label={t("Confirmed findings")} value={findingCount} icon={BugIcon} sub={t("this task")} />
        <StatCard
          label={t("Total intents")}
          value={intentCount(intents)}
          icon={AlertTriangleIcon}
          sub={t("all intents of this task")}
        />
      </div>
    </div>
  );
}

function egressDecisionVariant(decision: string) {
  if (decision === "deny" || decision.startsWith("deny_")) return "destructive" as const;
  if (decision === "error" || decision === "resolve_failed") return "secondary" as const;
  return "default" as const;
}

// TaskEgressCard shows what the per-task egress proxy actually enforces (the allowlist it was started
// with) and what it decided lately, so an operator can tell a blocked host from an unapproved one.
// Read-only; no polling — refresh re-reads on demand.
function TaskEgressCard({ taskId }: { taskId: string }) {
  const egress = useQuery({ queryKey: queryKeys.taskEgress(taskId), queryFn: () => api.taskEgress(taskId) });
  const view = egress.data ?? null;
  const busy = egress.isFetching;
  const err = egress.isError && !busy ? egress.error.message : "";

  // Until the first answer arrives, every field is unknown: rendering defaults here would warn about an
  // empty allowlist and a missing audit file that the response has not denied yet.
  if (!view && !err) return null;

  const domains = view?.domains ?? [];
  const cidrs = view?.cidrs ?? [];
  const allowRuleCount = view?.allow_rule_count ?? 0;
  // Newest first, whether the backend appended the entries oldest- or
  // newest-first. The notice below also fires when this cap hides entries the
  // response still carries, so a slice of 11 to 100 is not silently truncated.
  const allEntries = view?.entries ?? [];
  const recent = newestFirstEgressEntries(allEntries, egressRecentLimit);
  const olderHidden = olderEgressEntriesHidden(allEntries.length, recent.length, Boolean(view?.entries_truncated));

  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between gap-2 space-y-0">
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldCheckIcon className="size-4 text-emerald-500" /> {t("Task egress")}
          {view?.sandbox_mode ? <Badge variant="secondary">{view.sandbox_mode}</Badge> : null}
        </CardTitle>
        <Button
          size="icon-xs"
          variant="ghost"
          aria-label={t("Refresh")}
          disabled={busy}
          onClick={() => void egress.refetch()}
        >
          <RefreshCwIcon className={busy ? "animate-spin" : undefined} />
        </Button>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {err ? <p className="text-xs text-red-500">{err}</p> : null}
        {view?.scope_error && !egress.isError ? (
          <p className="text-xs text-amber-600 dark:text-amber-400">{view.scope_error}</p>
        ) : null}
        {view ? (
          <>
            <div className="flex flex-col gap-1.5">
              <div className="text-muted-foreground text-xs">{t("Enforced allowlist")}</div>
              {domains.length + cidrs.length > 0 ? (
                <div className="flex flex-wrap gap-1">
                  {[...domains, ...cidrs].map((value) => (
                    <Badge key={value} variant="outline" className="font-mono">
                      {value}
                    </Badge>
                  ))}
                </div>
              ) : egress.isError ? (
                <p className="text-muted-foreground text-xs">—</p>
              ) : (
                <p className="text-xs text-amber-600 dark:text-amber-400">
                  {t(
                    "The allowlist is empty: the proxy denies every connection until an operator approves task scope.",
                  )}
                </p>
              )}
              {allowRuleCount > 0 ? (
                <p className="text-muted-foreground text-xs">
                  {t("Task allow rules also grant egress: {count}.", { count: allowRuleCount })}
                </p>
              ) : null}
            </div>

            <div className="text-muted-foreground text-xs">
              {view?.audit_written ? (
                <span>
                  {formatBytes(view.audit_size)} ·{" "}
                  {view.audit_mtime ? new Date(view.audit_mtime).toLocaleString(intlLocale) : "—"} ·{" "}
                  {t("decisions from egress.jsonl")}
                </span>
              ) : egress.isError ? null : (
                <span>{t("The per-task audit file is not being written yet.")}</span>
              )}
            </div>

            {recent.length > 0 ? (
              <div className="flex flex-col gap-1">
                {recent.map((entry, i) => (
                  <div
                    key={egressEntryKey(i, entry)}
                    className="flex items-center gap-2 rounded-md border px-2 py-1 text-xs"
                  >
                    <span className="min-w-0 flex-1 truncate font-mono">
                      {entry.host}:{entry.port}
                    </span>
                    <Badge variant={egressDecisionVariant(entry.decision)}>{entry.decision}</Badge>
                    <span className="text-muted-foreground truncate font-mono">{entry.resolved_ip}</span>
                    <span className="text-muted-foreground shrink-0">{formatShortDateTime(entry.ts)}</span>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-muted-foreground text-xs">{t("No decisions recorded yet.")}</p>
            )}
            {olderHidden ? <p className="text-muted-foreground text-xs">{t("Older entries are not shown.")}</p> : null}
          </>
        ) : null}
      </CardContent>
    </Card>
  );
}

const JEPA_MODE_LABELS: Record<string, string> = {
  off: t("Off"),
  shadow: t("Shadow"),
  active: t("Active"),
};

// Operator wording of the world model service state the backend reports.
const JEPA_SERVICE_LABELS: Record<string, string> = {
  off: t("Not used"),
  closed: t("Reachable"),
  open: t("Unreachable"),
  half_open: t("Retrying"),
};

const JEPA_SURPRISE_LABELS: Record<string, string> = {
  structural_shift: t("Structure changed"),
  status_shift: t("Status changed"),
  new_route: t("New route"),
};

const jepaSurprisesShown = 5;

function jepaServiceVariant(service: string) {
  if (service === "open") return "destructive" as const;
  if (service === "half_open") return "secondary" as const;
  if (service === "off") return "outline" as const;
  return "default" as const;
}

// jepaRate is hit / (hit + other) as a whole percentage, or a dash when nothing was counted.
function jepaRate(hit: number, other: number): string {
  if (hit + other <= 0) return "-";
  return Math.round((hit / (hit + other)) * 100) + "%";
}

// TaskJepaCard shows the optional world model for this task: the service state, what it read and
// scored, how its predictions held up and the latest surprises. Read-only; no polling, refresh re-reads
// on demand. It renders nothing until the first answer arrives, and nothing while the feature is off
// and has recorded nothing for this task, so a default install keeps the tab unchanged.
function TaskJepaCard({ taskId }: { taskId: string }) {
  const jepa = useQuery({ queryKey: queryKeys.taskJepa(taskId), queryFn: () => api.taskJepa(taskId) });

  const view = jepa.data;
  if (!view) return null;
  const { status, counters, calibration, surprises } = view;
  if (status.mode === "off" && !status.recording && counters.observed === 0 && surprises.length === 0) return null;

  const cells: [string, number][] = [
    [t("Exchanges read"), counters.observed],
    [t("Calls scored"), counters.advised],
    [t("Held back, no change expected"), counters.pruned_noop],
    [t("Held back, refusal expected"), counters.pruned_block],
    [t("Surprises"), counters.surprises],
    [t("Surprises filtered out"), counters.suppressed],
  ];
  if (status.recording) cells.push([t("Transitions written (all tasks)"), status.transitions_written]);
  const dropping = status.recording && (status.transitions_dropped > 0 || status.exchanges_dropped > 0);

  const compared = calibration.compared;
  const calibrationCells: [string, string | number][] =
    compared > 0
      ? [
          [t("Transitions compared"), compared],
          [t("Mean uncertainty"), (calibration.uncertainty_sum / compared).toFixed(2)],
          [t("Mean surprise"), (calibration.surprise_sum / compared).toFixed(2)],
          [t("No-change precision"), jepaRate(calibration.noop_hit, calibration.noop_false)],
          [t("No-change recall"), jepaRate(calibration.noop_hit, calibration.noop_miss)],
          [t("Refusal precision"), jepaRate(calibration.block_hit, calibration.block_false)],
          [t("Refusal recall"), jepaRate(calibration.block_hit, calibration.block_miss)],
        ]
      : [];

  const shown = surprises.slice(0, jepaSurprisesShown);

  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between gap-2 space-y-0">
        <CardTitle className="flex items-center gap-2 text-base">
          <ActivityIcon className="size-4 text-violet-500" /> {t("World model")}
          <Badge variant="secondary">{JEPA_MODE_LABELS[status.mode] ?? status.mode}</Badge>
          <Badge variant={jepaServiceVariant(status.service)}>
            {JEPA_SERVICE_LABELS[status.service] ?? status.service}
          </Badge>
        </CardTitle>
        <Button
          size="icon-xs"
          variant="ghost"
          aria-label={t("Refresh")}
          disabled={jepa.isFetching}
          onClick={() => void jepa.refetch()}
        >
          <RefreshCwIcon className={jepa.isFetching ? "animate-spin" : undefined} />
        </Button>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {jepa.error ? <p className="text-xs text-red-500">{jepa.error.message}</p> : null}

        <div className="flex flex-col gap-1.5">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="text-muted-foreground">{t("Model")}</span>
            {status.model ? <span className="font-mono">{status.model}</span> : null}
            <span>{status.trained ? t("Trained") : t("Not trained yet")}</span>
          </div>
          {status.mode !== "off" && !status.trained ? (
            <p className="text-muted-foreground text-xs">{t("An untrained model is never acted on.")}</p>
          ) : null}
          {status.last_error ? (
            <p className="text-xs text-amber-600 dark:text-amber-400">
              {t("Last service error: {error}", { error: status.last_error })}
            </p>
          ) : null}
        </div>

        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          {cells.map(([label, value]) => (
            <div key={label}>
              <div className="text-xs text-muted-foreground">{label}</div>
              <div className="mt-1 text-lg font-semibold tabular-nums">{value}</div>
            </div>
          ))}
        </div>
        {dropping ? (
          <p className="text-xs text-amber-600 dark:text-amber-400">
            {t("Recording is dropping under load: {transitions} transitions and {exchanges} exchanges dropped.", {
              transitions: status.transitions_dropped,
              exchanges: status.exchanges_dropped,
            })}
          </p>
        ) : null}

        {calibrationCells.length > 0 ? (
          <div className="flex flex-col gap-1.5">
            <div className="text-muted-foreground text-xs">{t("Calibration")}</div>
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              {calibrationCells.map(([label, value]) => (
                <div key={label}>
                  <div className="text-xs text-muted-foreground">{label}</div>
                  <div className="mt-1 text-sm font-semibold tabular-nums">{value}</div>
                </div>
              ))}
            </div>
          </div>
        ) : null}

        {shown.length > 0 ? (
          <div className="flex flex-col gap-1">
            <div className="text-muted-foreground text-xs">{t("Latest surprises")}</div>
            {shown.map((s) => (
              <div key={s.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2 py-1 text-xs">
                <span className="text-muted-foreground shrink-0">{formatShortDateTime(s.created_at)}</span>
                <Badge variant="secondary">{JEPA_SURPRISE_LABELS[s.code] ?? s.code}</Badge>
                {s.asset_id != null ? <span>{t("Asset {id}", { id: s.asset_id })}</span> : null}
                <span className="min-w-0 truncate font-mono">{s.actor}</span>
                <span className="text-muted-foreground min-w-0 truncate font-mono">{s.exchange_id}</span>
                <span className="tabular-nums">{t("Score {score}", { score: s.surprise.toFixed(2) })}</span>
                {s.node_id != null ? <Badge variant="outline">{t("Hint written")}</Badge> : null}
              </div>
            ))}
            {surprises.length > shown.length ? (
              <p className="text-muted-foreground text-xs">
                {t("{count} more", { count: surprises.length - shown.length })}
              </p>
            ) : null}
            {status.mode === "shadow" ? (
              <p className="text-muted-foreground text-xs">{t("In shadow mode nothing acts on these.")}</p>
            ) : null}
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

const RULE_CHANGE_KEY = ["taskInterceptRuleChange"] as const;
type RuleChange = { task: string; id: number; change: "remove" | { enabled: boolean } };

function applyRuleChange(rules: AssetInterceptRule[], { id, change }: RuleChange): AssetInterceptRule[] {
  return change === "remove"
    ? rules.filter((r) => r.id !== id)
    : rules.map((r) => (r.id === id ? { ...r, ...change } : r));
}

const TASK_RULE_KIND_OPTIONS: { value: AssetInterceptKind; label: string; placeholder: string }[] = [
  { value: "exact_domain", label: t("Domain (exact)"), placeholder: "example.gov.cn" },
  { value: "exact_ip", label: t("IP (exact)"), placeholder: "203.0.113.10" },
  { value: "exact_url", label: t("URL (exact)"), placeholder: "https://example.com/login" },
  { value: "domain_suffix", label: t("Domain (suffix)"), placeholder: "example.com" },
  { value: "fuzzy_domain", label: t("Domain (fuzzy)"), placeholder: ".gov.cn" },
  { value: "fuzzy_ip", label: t("IP (fuzzy)"), placeholder: "203.0.113." },
  { value: "fuzzy_url", label: t("URL (fuzzy)"), placeholder: "/admin" },
  { value: "cidr", label: "CIDR", placeholder: "192.168.0.0/16" },
];

const TASK_RULE_KIND_LABEL: Record<AssetInterceptKind, string> = Object.fromEntries(
  TASK_RULE_KIND_OPTIONS.map((o) => [o.value, o.label]),
) as Record<AssetInterceptKind, string>;

// TaskInterceptRulesCard manages "task-level asset intercept / allow rules" on the task detail overview:
// list + add + inline edit + delete + enable toggle. Rules apply to this task only and never enter the global table.
function TaskInterceptRulesCard({ taskId }: { taskId: string }) {
  const [state, dispatch] = React.useReducer(taskInterceptRulesCardReducer, initialTaskInterceptRulesCardState);
  const { action: newAction, kind: newKind, pattern: newPattern, note: newNote } = state.form;
  const { id: editId, action: editAction, kind: editKind, pattern: editPattern, note: editNote } = state.editor;
  // The gate is its own read and its own write, so it keeps local state beside the reducer.
  // targetGate is undefined until the task row is read, so the switch never shows a guessed state.
  const [targetGate, setTargetGate] = React.useState<boolean | undefined>(undefined);
  const [taskFinished, setTaskFinished] = React.useState(false);
  const [gateBusy, setGateBusy] = React.useState(false);
  const [gateErr, setGateErr] = React.useState("");
  // Turbo is read with the gate (same task row) but written on its own. undefined = not read yet,
  // null = the backend did not report the field, so the switch never shows a guessed state.
  const [turbo, setTurbo] = React.useState<boolean | null | undefined>(undefined);
  const [turboBusy, setTurboBusy] = React.useState(false);
  const [turboErr, setTurboErr] = React.useState("");
  // Switching between two task details keeps this card mounted, so a response can arrive after the
  // operator moved to another task. Two things guard every state write: taskIdRef names the task the
  // card shows now (a write started for the previous task returns early), and the request counters drop
  // a response that a newer request for the same task has already superseded.
  const taskIdRef = React.useRef(taskId);
  taskIdRef.current = taskId;
  const gateRequestRef = React.useRef(0);
  const turboRequestRef = React.useRef(0);

  const queryClient = useQueryClient();
  const rulesQuery = useQuery({
    queryKey: queryKeys.taskInterceptRules(taskId),
    queryFn: () => api.taskInterceptRules(taskId),
  });
  const pendingRules = usePendingVariables<RuleChange>(RULE_CHANGE_KEY).filter((c) => c.task === taskId);
  const rules = pendingRules.reduce(applyRuleChange, rulesQuery.data ?? []);
  const changeRule = useMutation({
    mutationKey: RULE_CHANGE_KEY,
    scope: { id: "task-intercept-rule" },
    mutationFn: async ({ task, id, change }: RuleChange) => {
      if (change === "remove") await api.deleteTaskInterceptRule(task, id);
      else await api.toggleTaskInterceptRule(task, id, change.enabled);
    },
    onSuccess: (_, v) =>
      writeQueryData<AssetInterceptRule[]>(
        queryClient,
        queryKeys.taskInterceptRules(v.task),
        (cur) => cur && applyRuleChange(cur, v),
      ),
    onError: (e, { change }) =>
      toast.error(
        change === "remove"
          ? t("Delete failed: {error}", { error: e.message })
          : t("Update failed: {error}", { error: e.message }),
      ),
    onSettled: (_data, _error, { task }) =>
      void refreshQueries(queryClient, { queryKey: queryKeys.taskInterceptRules(task) }),
  });
  const rulesRead = useReadState(queryKeys.taskInterceptRules(taskId), { silent: true });
  const rulesFresh = rulesRead.fresh;
  const reloadRules = () => refreshQueries(queryClient, { queryKey: queryKeys.taskInterceptRules(taskId) });

  const loadGate = React.useCallback(async () => {
    if (taskIdRef.current !== taskId) return;
    const request = ++gateRequestRef.current;
    // A Turbo toggle that starts while this read is in flight wins over the read's Turbo value.
    const turboRequest = turboRequestRef.current;
    setGateErr("");
    try {
      const task = await api.task(taskId);
      if (taskIdRef.current !== taskId || gateRequestRef.current !== request) return;
      // A backend that omits the field reads as unknown, never as "off".
      setTargetGate(typeof task.target_gate === "boolean" ? task.target_gate : undefined);
      if (turboRequestRef.current === turboRequest) setTurbo(typeof task.turbo === "boolean" ? task.turbo : null);
      setTaskFinished(task.status === "done" || task.status === "failed" || task.status === "timeout");
    } catch (e) {
      if (taskIdRef.current !== taskId || gateRequestRef.current !== request) return;
      setTargetGate(undefined);
      setGateErr((e as Error).message);
    }
  }, [taskId]);

  // The rules and the gate are read separately: a failure in one must not hide the other, and a failed
  // gate read must never leave the switch disabled with no way to retry. The gate state is dropped on a
  // task switch so the switch cannot show, or write, the previous task's value.
  React.useEffect(() => {
    setTargetGate(undefined);
    setTaskFinished(false);
    setGateErr("");
    setGateBusy(false);
    setTurbo(undefined);
    setTurboErr("");
    setTurboBusy(false);
    void loadGate();
  }, [loadGate]);

  // toggleTargetGate flips the task's target gate. The API answers the patched task, so the switch shows
  // the state the backend actually stored rather than the one that was clicked.
  async function toggleTargetGate(next: boolean) {
    const request = ++gateRequestRef.current;
    setGateBusy(true);
    setGateErr("");
    try {
      const task = await api.setTaskTargetGate(taskId, next);
      if (taskIdRef.current !== taskId || gateRequestRef.current !== request) return;
      setTargetGate(typeof task.target_gate === "boolean" ? task.target_gate : undefined);
    } catch (e) {
      if (taskIdRef.current !== taskId || gateRequestRef.current !== request) return;
      setGateErr((e as Error).message);
    } finally {
      if (taskIdRef.current === taskId && gateRequestRef.current === request) setGateBusy(false);
    }
  }

  // toggleTurbo flips the task's Turbo mode the same way: the switch shows the value the backend stored.
  // The PATCH goes through http(), which fires the posture refresh event so the global banner updates.
  async function toggleTurbo(next: boolean) {
    const request = ++turboRequestRef.current;
    setTurboBusy(true);
    setTurboErr("");
    try {
      const task = await api.setTaskTurbo(taskId, next);
      if (taskIdRef.current !== taskId || turboRequestRef.current !== request) return;
      setTurbo(typeof task.turbo === "boolean" ? task.turbo : null);
    } catch (e) {
      if (taskIdRef.current !== taskId || turboRequestRef.current !== request) return;
      setTurboErr((e as Error).message);
    } finally {
      if (taskIdRef.current === taskId && turboRequestRef.current === request) setTurboBusy(false);
    }
  }

  const save = useMutation({
    mutationFn: ({ taskId: id, rule }: { taskId: string; rule: AssetInterceptRule | null }) =>
      rule
        ? api.updateTaskInterceptRule(id, rule.id, {
            action: editAction,
            kind: editKind,
            pattern: editPattern.trim(),
            note: editNote.trim(),
            enabled: rule.enabled,
          })
        : api.createTaskInterceptRule(id, {
            action: newAction,
            kind: newKind,
            pattern: newPattern.trim(),
            note: newNote.trim(),
            enabled: true,
          }),
    onSuccess: (_, { taskId: id, rule }) => {
      if (taskIdRef.current === id) dispatch({ type: rule ? "ruleSaved" : "ruleAdded" });
      return refreshQueries(queryClient, { queryKey: queryKeys.taskInterceptRules(id) });
    },
  });
  const busy = save.isPending;
  const err = save.isError && save.variables.taskId === taskId ? save.error.message : "";

  function add() {
    if (!newPattern.trim()) return;
    save.mutate({ taskId, rule: null });
  }

  function saveEdit(r: AssetInterceptRule) {
    if (!rulesFresh || !editPattern.trim()) return;
    save.mutate({ taskId, rule: r });
  }

  function startEdit(r: AssetInterceptRule) {
    if (!rulesFresh) return;
    save.reset();
    dispatch({ type: "editStarted", rule: r });
  }

  function remove(r: AssetInterceptRule) {
    if (rulesRead.seen) changeRule.mutate({ task: taskId, id: r.id, change: "remove" });
  }

  function toggle(r: AssetInterceptRule) {
    if (rulesRead.seen) changeRule.mutate({ task: taskId, id: r.id, change: { enabled: !r.enabled } });
  }

  // Only an enabled block rule is affected by the gate; an allow rule or a switched-off rule is not, so the
  // amber warning below must not fire for them.
  const blockRuleCount = rules.filter((r) => r.enabled && r.action !== "allow").length;
  const mayHaveBlockRules = blockRuleCount > 0 || !rulesQuery.isSuccess;
  const placeholder = TASK_RULE_KIND_OPTIONS.find((o) => o.value === newKind)?.placeholder ?? "";

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldCheckIcon className="size-4 text-sky-500" /> {t("Task-level asset intercept / allow")}
          <span className="text-muted-foreground text-xs font-normal">
            {t("(this task only, never global; block rules evaluate before allow rules, {count} in total)", {
              count: rules.length,
            })}
          </span>
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {/* Target gate: the switch that decides whether the block rules below are matched against outbound
            network targets at all. It is editable mid-run; the next tool call reads the new value. */}
        <div className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-2 text-sm">
          <Switch
            id={`task-target-gate-${taskId}`}
            aria-describedby={`task-target-gate-note-${taskId}`}
            checked={targetGate === true}
            disabled={gateBusy || targetGate === undefined || taskFinished}
            onCheckedChange={(checked) => void toggleTargetGate(checked)}
          />
          <label htmlFor={`task-target-gate-${taskId}`} className="cursor-pointer font-medium">
            {t("Target gate (approve outbound network targets)")}
          </label>
          {turbo === true && (
            <Badge variant="outline" className="border-amber-500/50 text-amber-700 dark:text-amber-300">
              {t("Turbo on")}
            </Badge>
          )}
          <span
            id={`task-target-gate-note-${taskId}`}
            className={`text-xs ${
              targetGate === false && mayHaveBlockRules ? "text-amber-600 dark:text-amber-400" : "text-muted-foreground"
            }`}
          >
            {targetGate === undefined
              ? gateErr
                ? t("The gate state could not be read.")
                : t("Reading the gate state…")
              : targetGate
                ? t(
                    "On: a block rule stops the call before it runs. A target that no approval pin covers waits about five minutes for your decision, then the call is refused.",
                  )
                : mayHaveBlockRules
                  ? t(
                      "Off: outbound connections are not checked, so the block rules below are NOT evaluated for network targets. Turn the gate on to enforce them.",
                    )
                  : t("Off: outbound connections are not checked against these rules.")}
          </span>
          {targetGate === undefined && gateErr && (
            <Button size="sm" variant="ghost" className="h-6 shrink-0 px-1.5" onClick={() => void loadGate()}>
              <RefreshCwIcon className="size-3.5" /> {t("Retry")}
            </Button>
          )}
          {gateErr && targetGate !== undefined && <span className="text-xs text-red-500">{gateErr}</span>}
          {taskFinished && (
            <span className="text-muted-foreground text-xs">
              {t("This task has finished, so no tool call reads this gate.")}
            </span>
          )}
        </div>
        {/* Turbo: accepts this task's approval requests automatically. It does not touch the gate above,
            the block rules or any network control. Editable mid-run like the gate. */}
        <div className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-2 text-sm">
          <Switch
            id={`task-turbo-${taskId}`}
            aria-describedby={`task-turbo-note-${taskId}`}
            checked={turbo === true}
            disabled={turboBusy || typeof turbo !== "boolean" || taskFinished}
            onCheckedChange={(checked) => void toggleTurbo(checked)}
          />
          <label htmlFor={`task-turbo-${taskId}`} className="cursor-pointer font-medium">
            {t("Turbo mode (accept approvals automatically)")}
          </label>
          <span
            id={`task-turbo-note-${taskId}`}
            className={`text-xs ${turbo === true ? "text-amber-600 dark:text-amber-400" : "text-muted-foreground"}`}
          >
            {turbo === undefined
              ? gateErr
                ? t("The Turbo state could not be read.")
                : t("Reading the Turbo state...")
              : turbo === null
                ? t("This server does not report Turbo mode.")
                : turbo
                  ? t(
                      "On: approvals of this task are accepted automatically and recorded as Turbo decisions. Block rules and network controls still apply; approvals of persistent changes and of commands a deny rule may match still wait for an operator.",
                    )
                  : t("Off: approvals of this task wait for an operator.")}
          </span>
          {turboErr && <span className="text-red-500 text-xs">{turboErr}</span>}
        </div>
        <p className="text-muted-foreground text-xs">
          {t(
            "Allow rules do not apply to this gate: they set asset scope and the sandbox egress list. The gate asks for every target until an approval pins it.",
          )}
        </p>
        {/* Add form */}
        <div className="flex flex-wrap items-center gap-2">
          <NativeSelect
            size="sm"
            value={newAction}
            onChange={(e) => dispatch({ type: "formChanged", patch: { action: e.target.value as "block" | "allow" } })}
          >
            <NativeSelectOption value="block">{t("Block")}</NativeSelectOption>
            <NativeSelectOption value="allow">{t("Allow")}</NativeSelectOption>
          </NativeSelect>
          <NativeSelect
            size="sm"
            value={newKind}
            onChange={(e) => dispatch({ type: "formChanged", patch: { kind: e.target.value as AssetInterceptKind } })}
          >
            {TASK_RULE_KIND_OPTIONS.map((o) => (
              <NativeSelectOption key={o.value} value={o.value}>
                {o.label}
              </NativeSelectOption>
            ))}
          </NativeSelect>
          <Input
            className="h-7 min-w-56 flex-1 text-sm"
            placeholder={placeholder}
            value={newPattern}
            onChange={(e) => dispatch({ type: "formChanged", patch: { pattern: e.target.value } })}
            onKeyDown={(e) => {
              if (e.key === "Enter") add();
            }}
            disabled={busy}
          />
          <Input
            className="h-7 w-36 text-sm"
            placeholder={t("Note (optional)")}
            value={newNote}
            onChange={(e) => dispatch({ type: "formChanged", patch: { note: e.target.value } })}
            disabled={busy}
          />
          <Button size="sm" variant="outline" disabled={busy || !newPattern.trim()} onClick={() => add()}>
            <PlusIcon className="size-3.5" /> {t("Add")}
          </Button>
          {err && <span className="text-xs text-red-500">{err}</span>}
        </div>
        {/* Rule list */}
        {rulesQuery.isError && <ReadErrorNotice error={rulesQuery.error} onRetry={() => void rulesQuery.refetch()} />}
        {rules.length > 0 ? (
          <div className="flex flex-col gap-1.5">
            {rules.map((r) =>
              editId === r.id ? (
                <div key={r.id} className="flex flex-wrap items-center gap-2 rounded-md border px-2.5 py-1.5">
                  <NativeSelect
                    size="sm"
                    value={editAction}
                    onChange={(e) =>
                      dispatch({ type: "editorChanged", patch: { action: e.target.value as "block" | "allow" } })
                    }
                  >
                    <NativeSelectOption value="block">{t("Block")}</NativeSelectOption>
                    <NativeSelectOption value="allow">{t("Allow")}</NativeSelectOption>
                  </NativeSelect>
                  <NativeSelect
                    size="sm"
                    value={editKind}
                    onChange={(e) =>
                      dispatch({ type: "editorChanged", patch: { kind: e.target.value as AssetInterceptKind } })
                    }
                  >
                    {TASK_RULE_KIND_OPTIONS.map((o) => (
                      <NativeSelectOption key={o.value} value={o.value}>
                        {o.label}
                      </NativeSelectOption>
                    ))}
                  </NativeSelect>
                  <Input
                    className="h-7 min-w-56 flex-1 text-sm"
                    value={editPattern}
                    onChange={(e) => dispatch({ type: "editorChanged", patch: { pattern: e.target.value } })}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") saveEdit(r);
                      if (e.key === "Escape") dispatch({ type: "editCancelled" });
                    }}
                    disabled={busy}
                    autoFocus
                  />
                  <Input
                    className="h-7 w-36 text-sm"
                    placeholder={t("Note (optional)")}
                    value={editNote}
                    onChange={(e) => dispatch({ type: "editorChanged", patch: { note: e.target.value } })}
                    disabled={busy}
                  />
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 shrink-0 px-1.5"
                    disabled={busy || !rulesFresh || !editPattern.trim()}
                    onClick={() => saveEdit(r)}
                  >
                    <CheckIcon className="size-3.5 text-emerald-500" />
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 shrink-0 px-1.5"
                    disabled={busy}
                    onClick={() => dispatch({ type: "editCancelled" })}
                  >
                    <XIcon className="size-3.5" />
                  </Button>
                </div>
              ) : (
                <div key={r.id} className="flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-sm">
                  <span
                    className={`shrink-0 rounded px-1.5 py-0.5 text-xs ${
                      r.action === "allow"
                        ? "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                        : "bg-red-500/15 text-red-600 dark:text-red-400"
                    }`}
                  >
                    {r.action === "allow" ? t("Allow") : t("Block")}
                  </span>
                  <span className="text-muted-foreground shrink-0 text-xs">{TASK_RULE_KIND_LABEL[r.kind]}</span>
                  <code className="bg-muted min-w-0 flex-1 truncate rounded px-1.5 py-0.5 text-xs">{r.pattern}</code>
                  {r.note && (
                    <span className="text-muted-foreground max-w-[120px] shrink-0 truncate text-xs">{r.note}</span>
                  )}
                  <Switch checked={r.enabled} disabled={!rulesRead.seen} onCheckedChange={() => toggle(r)} />
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 shrink-0 px-1.5"
                    disabled={busy || !rulesFresh}
                    onClick={() => startEdit(r)}
                  >
                    <PencilIcon className="size-3.5" />
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 shrink-0 px-1.5"
                    disabled={busy || !rulesRead.seen}
                    onClick={() => remove(r)}
                  >
                    <Trash2Icon className="size-3.5 text-red-500" />
                  </Button>
                </div>
              ),
            )}
          </div>
        ) : rulesQuery.isSuccess ? (
          <p className="text-muted-foreground text-sm">
            {t(
              'No task-level rules. A "Block" hit forbids testing; "Allow" is a whitelist — once configured, this task only permits assets that match an allow rule (no whitelist when unconfigured).',
            )}
          </p>
        ) : null}
      </CardContent>
    </Card>
  );
}
