// Real backend client. /api/* is proxied to the Go backend (next.config rewrites).
// Returns the domain types in lib/types.ts. Shapes match the backend handlers;
// a few fields the backend serializes differently (e.g. created_at as a unix int)
// are passed through and formatted at the call site.

import { t } from "@/i18n";
import type { ChatMention } from "@/lib/chat-mentions";
import { MOCK } from "@/lib/mock/enabled";
import { mockHandle } from "@/lib/mock/handler";
import { SSEStream } from "@/lib/sse";
import type {
  ActiveFindingRetest,
  Activity,
  Agent,
  AgentDetail,
  AgentTrigger,
  ArchiveBatchItem,
  Asset,
  AssetInterceptRule,
  AssetInterceptRuleInput,
  AtlasCapability,
  AtlasCoverageRow,
  AtlasKind,
  AtlasMapping,
  AtlasNavigatorLayer,
  AtlasObject,
  AtlasProfile,
  AtlasRelationship,
  AttackCapability,
  AttackCoverageReport,
  AttackDomain,
  AttackMapping,
  AttackMatrix,
  AttackNavigatorLayer,
  AttackObject,
  Audit,
  BatchCategoryItem,
  BatchControlItem,
  CacheStats,
  CapecCapability,
  CapecCoverageReport,
  CapecKind,
  CapecMapping,
  CapecObject,
  CapecRelationship,
  ChatAttachment,
  ChatBridge,
  ChatBridgeIdentity,
  CommandRecord,
  Company,
  CompanyScopeMutation,
  CompanyScopeRule,
  Conversation,
  ConvTokenSummary,
  CoverageAssetRefs,
  CoverageGraphData,
  D3fendAssessment,
  D3fendCapability,
  D3fendCountermeasure,
  D3fendCoverageRow,
  D3fendKind,
  D3fendMapping,
  D3fendObject,
  D3fendProfile,
  D3fendRelation,
  DailyTokenBucket,
  DeleteTaskOptions,
  DeleteTaskResult,
  DynamicRun,
  DynamicSummary,
  Edge,
  Emb3dCapability,
  Emb3dCoverageRow,
  Emb3dKind,
  Emb3dMapping,
  Emb3dObject,
  Emb3dProfile,
  Emb3dPropertyInference,
  Emb3dRelationship,
  Emb3dReport,
  EngageAttackMapping,
  EngageCapability,
  EngageCoverageRow,
  EngageKind,
  EngageLayer,
  EngageMapping,
  EngageObject,
  EngageProfile,
  EngageRelationship,
  EvidenceBodyPreview,
  ExplorationNodePage,
  ExplorationNodeQuery,
  FightCapability,
  FightCoverageRow,
  FightKind,
  FightMapping,
  FightNavigatorLayer,
  FightObject,
  FightProfile,
  FightRelationship,
  Finding,
  FindingAssetTree,
  FindingDeepenResponse,
  FindingGroupsPage,
  FindingQuery,
  FindingReportState,
  FindingRetest,
  FindingStats,
  FindingStatus,
  FindingsPage,
  FindingTraffic,
  FindingTrafficDetail,
  IntentAsset,
  InterceptApprovalFilter,
  InterceptApprovalRow,
  InterceptDetail,
  InterceptPending,
  InterceptRule,
  JudgeConfig,
  JudgeUsage,
  LearningInsight,
  LLMPoolStatus,
  LLMProfile,
  LLMRecordDetail,
  LLMRecordItem,
  LLMRetryOverride,
  LLMRetryPolicy,
  LLMTask,
  MCPServer,
  MCPTool,
  MissingSkill,
  ModelTokenStat,
  NotificationChannel,
  NotificationDelivery,
  NotificationFilter,
  NotificationMeta,
  OpsecAssessment,
  OpsecCanary,
  OpsecCanaryHit,
  OpsecUebaStats,
  PromptVar,
  PromptVersion,
  QAIJob,
  QAIPQCSummary,
  QAIProvider,
  QAIStatus,
  QAIToolMeta,
  QAIVendor,
  QDTInput,
  QDTRun,
  QDTSummary,
  QRTGraph,
  QRTGraphSummary,
  QRTObservation,
  QRTRun,
  QRTRunSummary,
  RAGSearchResponse,
  RAGStats,
  SessionTokenUsage,
  Settings,
  Severity,
  SharedBrowserAction,
  SharedBrowserInput,
  SharedBrowserStatus,
  SkillCall,
  SkillItem,
  SSProject,
  SSTask,
  Stats,
  TamperDryRunRequest,
  TamperDryRunResult,
  TamperHook,
  TamperHookInput,
  TamperHooksListResp,
  TamperHookVersion,
  Task,
  TaskArchive,
  TaskArchivePage,
  TaskAssetMutation,
  TaskAssetScopeMutation,
  TaskCategory,
  TaskConstraint,
  TaskCredential,
  TaskCredentialInput,
  TaskGoal,
  TaskLLMResolutions,
  TaskNode,
  TaskScopeRow,
  TaskTemplate,
  TokenDiffResponse,
  TokenTotal,
  TokenUsage,
  Tool,
  ToolStat,
  TrafficDetail,
  TrafficEvidenceRef,
  TrafficEvidenceRole,
  TrafficHARExportMeta,
  TrafficHARImportResult,
  TrafficHost,
  TrafficReplayRequest,
  TrafficReplayResult,
  TrafficResp,
  TrafficStreamDirection,
  TrafficStreamPage,
  UEBAAnomaly,
  UEBAIncident,
  UsageStats,
  WorkspaceFile,
  WorkspaceListing,
} from "@/lib/types";

// Combined file data per attachment upload; matches maxChatUpload in server/chatupload.go.
const MAX_CHAT_UPLOAD_BYTES = 512 * 1024 * 1024;

function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem("artex_token");
}

// ApiError is what http() throws for a non-2xx response: the message is the
// server's {error} (or "METHOD path: status"), and status lets callers tell
// failures apart.
export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export async function http<T>(path: string, init?: RequestInit): Promise<T> {
  if (MOCK) return mockHandle<T>(init?.method ?? "GET", path, init?.body ?? null);
  const token = getToken();
  const r = await fetch(`/api${path}`, {
    ...init,
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  if (r.status === 401) {
    if (typeof window !== "undefined") {
      localStorage.removeItem("artex_token");
      document.cookie = `artex_token=; path=/; max-age=0; SameSite=Lax${window.location.protocol === "https:" ? "; Secure" : ""}`;
      window.location.href = "/login";
    }
    throw new Error(t("Unauthorized"));
  }
  if (!r.ok) {
    const fallback = `${init?.method ?? "GET"} ${path}: ${r.status}`;
    let message = fallback;
    try {
      const payload = (await r.json()) as { error?: unknown };
      if (typeof payload.error === "string" && payload.error.trim()) {
        message = payload.error.trim();
      }
    } catch {
      // Keep the status-based fallback for empty or non-JSON error responses.
    }
    throw new ApiError(message, r.status);
  }
  if (r.status === 204) return undefined as T;
  return r.json();
}

// sseUrl builds a URL for Server-Sent Events streams.
//
// Production (static export / Docker): the Go backend serves the web UI *and* the
// SSE streams on the same port, so we default to a same-origin (relative) URL.
// This is what makes reverse-proxy deploys work: a page loaded from
// https://<domain>/ connects to https://<domain>/api/..., which the proxy forwards
// to the backend — no need to expose :8787 publicly. Hardcoding :8787 here used to
// break exactly that (https://<domain>:8787/... is unreachable when only 443 is open).
//
// Dev (next dev): SSE must NOT go through the Next.js `/api` rewrite — that proxy
// buffers the streamed response, so event frames never reach the browser (the
// EventSource opens but receives 0 messages). So in dev only we connect straight
// to the Go backend on :8787, whose CORS is open.
//
// Override either default with NEXT_PUBLIC_SSE_BASE (set it to "" to force same-origin).
// openSSE sends Authorization on both same-origin and direct development streams;
// a reusable session token never becomes part of the URL.
// mockReport returns a canned Markdown report for the demo.
function mockReport(_task?: string): string {
  return `# ARTEX Penetration Test Report — Acme Corp

## Overview
- Scope: acme.com (incl. www / admin / api / shop / vpn subdomains)
- Confirmed findings: 6 (High 3 · Medium 3 · Low 2)
- Engine mode: exploring

## Key findings
1. **[High] Default admin credentials** admin.acme.com admin/admin123 → full backend takeover.
2. **[High] SQL injection** www.acme.com/search?q= → can read the acme_prod database.
3. **[High] IDOR** api.acme.com/v1/orders?id= → can read other users' orders without authorization (incl. phone numbers/addresses).
4. **[Medium] Reflected XSS**, **exposed .git source**, **login without rate limiting**.

## Recommendations
- Enforce admin password changes + enable MFA and ban default credentials.
- Parameterize search endpoint queries and encode output.
- Add object-level authorization checks to the API (IDOR) and rotate to a strong JWT secret.

> (demo) This report is generated from mock data for UI demonstration only.`;
}

export function sseUrl(path: string): string {
  const base =
    process.env.NEXT_PUBLIC_SSE_BASE ??
    (process.env.NODE_ENV !== "production" && typeof window !== "undefined"
      ? `${window.location.protocol}//${window.location.hostname}:8787`
      : "");
  if (!base) {
    return path;
  }
  return `${base}${path}`;
}

export function openSSE(path: string): SSEStream {
  return new SSEStream(sseUrl(path), getToken, () => {
    localStorage.removeItem("artex_token");
    document.cookie = `artex_token=; path=/; max-age=0; SameSite=Lax${window.location.protocol === "https:" ? "; Secure" : ""}`;
    window.location.href = "/login";
  });
}

const get = <T>(p: string) => http<T>(p);
const post = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "POST", body: body ? JSON.stringify(body) : undefined });
const put = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PUT", body: body ? JSON.stringify(body) : undefined });
const patch = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PATCH", body: body ? JSON.stringify(body) : undefined });
const del = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "DELETE", body: body ? JSON.stringify(body) : undefined });

// Go serializes nil slices as JSON null — coerce to [].
const arr = <T>(x: T[] | null | undefined): T[] => x ?? [];
const tq = (task?: string, sep: "?" | "&" = "?") => (task ? `${sep}task=${encodeURIComponent(task)}` : "");

// findingFilterParams serializes the findings page filters into a query string. List /
// groups / asset tree / export all share this one copy; add new filters only here (the backend parses only this one too).
function findingFilterParams(q: Omit<FindingQuery, "page" | "pageSize">): URLSearchParams {
  const p = new URLSearchParams();
  if (q.severity && q.severity !== "all") p.set("severity", q.severity);
  if (q.status && q.status !== "all") p.set("status", q.status);
  if (q.reportState && q.reportState !== "all") p.set("report_state", q.reportState);
  if (q.verificationStatus && q.verificationStatus !== "all") p.set("verification_status", q.verificationStatus);
  if (q.vulnclass && q.vulnclass !== "all") p.set("vulnclass", q.vulnclass);
  if (q.task && q.task !== "all") p.set("task_id", q.task);
  if (q.query?.trim()) p.set("q", q.query.trim());
  if (q.sort) p.set("sort", q.sort);
  if (q.assetScope) p.set("asset_scope", q.assetScope);
  if (q.company) p.set("company", q.company);
  return p;
}

function interceptPageQuery(page: number, size: number, filter: InterceptApprovalFilter) {
  const query = new URLSearchParams({ page: String(page), size: String(size) });
  if (filter.status) query.set("status", filter.status);
  if (filter.decision_source) query.set("decision_source", filter.decision_source);
  if (filter.decided_by) query.set("decided_by", filter.decided_by);
  return query.toString();
}

export const api = {
  // Backend application version (injected via ldflags at release, default "dev").
  // build.commit fills in the source revision for local builds, so the top bar
  // can show `dev (abc1234)` instead of a version that identifies nothing.
  // isolation: result of the startup agent isolation self-test; "degraded" shows a banner on every page.
  health: () =>
    get<{
      ok: boolean;
      service: string;
      version: string;
      build?: {
        version: string;
        commit?: string;
        go_version?: string;
        build_time?: string;
        modified?: boolean;
      };
      latest_version?: string;
      isolation?: { mode: "isolated" | "degraded"; reason?: string };
    }>("/health"),

  // ---- auth ----
  authStatus: () => get<{ initialized: boolean }>("/auth/status"),
  login: (username: string, password: string) => post<{ token: string }>("/auth/login", { username, password }),
  initPassword: (password: string, setupToken: string) =>
    post<{ token: string }>("/auth/init", { password, setup_token: setupToken }),
  changePassword: (oldPassword: string, newPassword: string) =>
    post<{ ok: boolean }>("/auth/change-password", { old_password: oldPassword, new_password: newPassword }),

  // ---- tasks ----
  tasks: (companyId: number | null = null) =>
    get<{ tasks: Task[]; active: string }>(`/tasks${companyId ? `?company=${companyId}` : ""}`).then((r) => ({
      tasks: arr(r.tasks),
      active: r.active ?? "",
    })),
  task: (id: string) => get<Task>(`/tasks/${encodeURIComponent(id)}`),
  createTask: (input: {
    name?: string;
    categoryId?: number;
    description: string;
    goal: string;
    llmProfileIds?: number[];
    llmRotate?: boolean;
    sourceTaskIds?: string[];
    companyIds?: number[];
    timeoutSeconds?: number;
    seedFirstIntent?: boolean;
    planHeartbeatSeconds?: number;
    coverageEnabled?: boolean;
    interceptRules?: AssetInterceptRuleInput[];
    credentials?: TaskCredentialInput[];
  }) =>
    post<Task>("/tasks", {
      name: input.name ?? "",
      category_id: input.categoryId ?? null,
      description: input.description,
      goal: input.goal,
      llm_profile_ids: input.llmProfileIds ?? [],
      llm_rotate: input.llmRotate ?? false,
      source_task_ids: input.sourceTaskIds ?? [],
      company_ids: input.companyIds ?? [],
      timeout_seconds: input.timeoutSeconds ?? 0,
      seed_first_intent: input.seedFirstIntent ?? false,
      plan_heartbeat_seconds: input.planHeartbeatSeconds ?? 0, // 0 = the backend normalizes to the default 600 (10min)
      coverage_enabled: input.coverageEnabled ?? true, // on by default; false disables the asset coverage feature
      intercept_rules: input.interceptRules ?? [], // task-level asset interception rules
      credentials: input.credentials ?? [], // test accounts declared at creation; an empty password = the agent generates and records it (#3)
    }),
  taskCategories: () => get<{ categories: TaskCategory[] }>("/task-categories").then((r) => arr(r.categories)),
  updateTask: (id: string, input: { name?: string; pinned?: boolean }) => patch<Task>(`/tasks/${id}`, input),
  renameTask: (id: string, name: string) => patch<Task>(`/tasks/${id}`, { name }),
  pinTask: (id: string, pinned: boolean) => patch<Task>(`/tasks/${id}`, { pinned }),
  createTaskCategory: (name: string) => post<TaskCategory>("/task-categories", { name }),
  taskCredentials: (id: string) => get<TaskCredential[]>(`/tasks/${id}/credentials`).then((r) => arr(r)),
  addTaskCredential: (id: string, input: TaskCredentialInput) =>
    post<TaskCredential>(`/tasks/${id}/credentials`, input),
  deleteTaskCredential: (id: string, cid: number) => del(`/tasks/${id}/credentials/${cid}`),
  renameTaskCategory: (id: number, name: string) => patch<TaskCategory>(`/task-categories/${id}`, { name }),
  deleteTaskCategory: (id: number) => del<{ deleted: number }>(`/task-categories/${id}`),
  updateTaskCategory: (taskId: string, categoryId?: number) =>
    patch<Task>(`/tasks/${taskId}/category`, { category_id: categoryId ?? null }),
  // omitting categoryId / undefined = move out of the category (the backend receives null)
  updateTasksCategory: (taskIds: string[], categoryId?: number) =>
    post<{ items: BatchCategoryItem[]; category: TaskCategory | null }>("/tasks/category/batch", {
      task_ids: taskIds,
      category_id: categoryId ?? null,
    }),
  taskTemplates: () => get<{ templates: TaskTemplate[] }>("/task-templates").then((r) => arr(r.templates)),
  createTaskTemplate: (
    input: Pick<TaskTemplate, "name" | "description" | "goal" | "category_id" | "intercept_rules">,
  ) => post<TaskTemplate>("/task-templates", input),
  updateTaskTemplate: (
    id: number,
    input: Partial<Pick<TaskTemplate, "name" | "description" | "goal" | "category_id" | "intercept_rules">>,
  ) => patch<TaskTemplate>(`/task-templates/${id}`, input),
  deleteTaskTemplate: (id: number) => del<{ deleted: number }>(`/task-templates/${id}`),
  updateTaskLLMProfiles: (id: string, llmProfileIds: number[], activeLLMProfileId?: number, llmRotate?: boolean) =>
    put<{
      id: string;
      llm_profile_ids: number[];
      llm_rotate: boolean;
      active_llm_profile_id?: number;
      llm_failover_state: string;
      reopened_intents: number;
      switch_event?: Activity;
    }>(`/tasks/${id}/llm`, {
      llm_profile_ids: llmProfileIds,
      active_llm_profile_id: activeLLMProfileId ?? null,
      llm_rotate: llmRotate,
    }),
  deleteTask: (id: string, options: DeleteTaskOptions) => del<DeleteTaskResult>(`/tasks/${id}`, options),
  controlTask: (id: string, action: "pause" | "resume" | "resume_planning") =>
    post<{ id: string; paused: boolean; queued: boolean; status: string }>(`/tasks/${id}/control`, { action }),
  extendTask: (id: string, seconds: number) =>
    post<{
      id: string;
      added_seconds: number;
      timeout_seconds: number;
      deadline_at: number;
      remaining_seconds: number;
    }>(`/tasks/${id}/extend`, { seconds }),
  // ---- shared browser (Function → Browser) ----
  browserStatus: () => get<SharedBrowserStatus>("/browser/status").then((s) => ({ ...s, tabs: arr(s.tabs) })),
  browserStart: () => post<SharedBrowserStatus>("/browser/start"),
  browserControl: (action: SharedBrowserAction, target?: string) =>
    post<SharedBrowserStatus>("/browser/control", { action, target: target ?? "" }),
  browserInput: (events: SharedBrowserInput[]) => post<void>("/browser/input", { events }),
  controlTasksBatch: (taskIds: string[], action: "pause" | "resume") =>
    post<{ items: BatchControlItem[] }>("/tasks/control/batch", { task_ids: taskIds, action }),
  taskArchives: (input?: { page?: number; size?: number; q?: string; state?: string }) => {
    const query = new URLSearchParams();
    query.set("page", String(input?.page ?? 1));
    query.set("size", String(input?.size ?? 20));
    if (input?.q) query.set("q", input.q);
    if (input?.state) query.set("state", input.state);
    return get<TaskArchivePage>(`/task-archives?${query.toString()}`).then((response) => ({
      ...response,
      items: arr(response.items),
    }));
  },
  taskArchive: (id: number) => get<TaskArchive>(`/task-archives/${id}`),
  archiveTask: (id: string) => post<TaskArchive>(`/tasks/${id}/archive`),
  archiveTasks: (taskIds: string[]) =>
    post<{ items: ArchiveBatchItem[] }>("/tasks/archive/batch", { task_ids: taskIds }),
  restoreTaskArchive: (id: number) => post<TaskArchive>(`/task-archives/${id}/restore`),
  restoreTaskArchives: (archiveIds: number[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/restore/batch", { archive_ids: archiveIds }),
  deleteTaskArchive: (id: number) => del<TaskArchive>(`/task-archives/${id}`),
  deleteTaskArchives: (archiveIds: number[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/delete/batch", { archive_ids: archiveIds }),
  controlIntent: (
    taskId: string,
    intentId: string,
    action: "pause" | "resume" | "cancel",
    reason?: string,
    // cancel only: soft (default, soft delete, intent set to deleted + deletion reason recorded) | hard (real delete, cascades to exclusive descendants).
    mode?: "soft" | "hard",
  ) =>
    post<{
      id: number;
      state: "paused" | "open" | "deleted" | "";
      deleted?: { intents: number; facts: number; findings: number; activities: number };
    }>(`/tasks/${taskId}/intents/${intentId}/control`, { action, reason: reason ?? "", mode: mode ?? "soft" }),
  sendWorkerMessage: (taskId: string, intentId: string, message: string, requestId: string) =>
    post<{
      id: number;
      state: "running";
      accepted: true;
      request_id: string;
    }>(`/tasks/${taskId}/intents/${intentId}/messages`, { message, request_id: requestId }),
  taskLLMResolution: (id: string) => get<TaskLLMResolutions>(`/tasks/${id}/llm/resolution`),
  // Rerun an intent that did not succeed (blocked/exhausted/stopped): set back to open, and a worker re-claims and reruns it from scratch.
  rerunIntent: (taskId: string, intentId: string) =>
    post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/${intentId}/rerun`),
  // Batch-rerun every blocked intent of this task (one-click retry all when a single network/LLM outage blocked several).
  rerunBlocked: (taskId: string) => post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/rerun-blocked`),
  setActive: (id: string) => post<{ active: string }>("/active", { id }),
  // ---- stats ----
  stats: (task?: string) => get<Stats>(`/stats${tq(task)}`),
  // Asset test coverage (rough estimate, for reference): share of in-scope assets touched by facts + total/tested per type.
  taskCoverage: (id: string) =>
    get<{
      enabled: boolean; // whether the asset coverage feature is on; when false the other fields are zero values
      scope_rows: number;
      denominator: number;
      tested: number;
      pct: number | null;
      by_type: { type: string; total: number; tested: number }[];
      // coverage ledger (absent when the feature is off): gaps = open items; an unexamined class is never clean
      gaps?: { kind: string; surface?: string; risk_area: string }[];
      completeness?: { complete: boolean; state: string; caveat: string };
    }>(`/tasks/${id}/coverage`),
  // Asset coverage graph: every in-scope asset + root-domain/company nodes used for connection, with tested/in_scope.
  taskCoverageGraph: (id: string) => get<CoverageGraphData>(`/tasks/${id}/coverage-graph`),
  // Global llm_usage aggregate (the dashboard's new token view): totals per profile + daily buckets.
  usageStats: (days = 365) => get<UsageStats>(`/tokens/usage?days=${days}`),
  tokenDiff: () => get<TokenDiffResponse>(`/tokens/diff`),
  ragStats: () => get<RAGStats>(`/rag/stats`),
  ragSearch: (query: string, limit = 5, mode = "hybrid") =>
    post<RAGSearchResponse>(`/rag/search`, { query, limit, mode }),
  cacheStats: () => get<CacheStats>(`/cache/stats`),
  learningInsights: () => get<{ insights: LearningInsight[] }>(`/learning/insights`),
  learningEvaluate: () => post<{ insights: LearningInsight[]; samples: number }>(`/learning/evaluate`, {}),
  opsecStats: () => get<OpsecUebaStats>(`/opsec/stats`),
  opsecAssessments: () => get<{ assessments: OpsecAssessment[] }>(`/opsec/assessments`),
  opsecCanaries: () => get<{ canaries: OpsecCanary[] }>(`/opsec/canaries`),
  opsecCanaryHits: () => get<{ hits: OpsecCanaryHit[] }>(`/opsec/canary-hits`),
  uebaAnomalies: () => get<{ anomalies: UEBAAnomaly[] }>(`/ueba/anomalies`),
  uebaIncidents: () => get<{ incidents: UEBAIncident[] }>(`/ueba/incidents`),
  uebaEvaluate: (actor: string, entity: string, window = 0) =>
    post<{ anomalies: UEBAAnomaly[]; incidents: UEBAIncident[] }>(`/ueba/evaluate`, {
      actor,
      entity,
      window,
    }),
  // ---- Goal management (overview) ----
  // All goals of this task (text/vulnclass/state).
  taskGoals: (id: string) =>
    get<{ goals: TaskGoal[] | null }>(`/tasks/${id}/goals`).then((response) => ({ goals: arr(response.goals) })),
  // Manually add a goal: write it into the graph, notify the planner, revive the task.
  addGoal: (id: string, text: string, vulnclass?: string) =>
    post<TaskGoal>(`/tasks/${id}/goals`, { text, vulnclass: vulnclass ?? "" }),
  // Manually edit goal text (and vulnclass): notify the planner it changed "from old to new", revive the task.
  updateGoal: (id: string, goalId: string, text: string, vulnclass?: string) =>
    patch<TaskGoal>(`/tasks/${id}/goals/${goalId}`, { text, vulnclass: vulnclass ?? "" }),
  // Manually delete a goal (hard delete): notify the planner; deleting does not revive the task.
  deleteGoal: (id: string, goalId: string) => del<{ ok: boolean }>(`/tasks/${id}/goals/${goalId}`),

  // ---- Operation constraints management (overview) ----
  // All operation constraints of this task (allow/deny).
  taskConstraints: (id: string) =>
    get<{ constraints: TaskConstraint[] | null }>(`/tasks/${id}/constraints`).then((response) => ({
      constraints: arr(response.constraints),
    })),
  // Add a constraint (no planner notification; the next planning round reads it naturally).
  addConstraint: (id: string, text: string, kind: TaskConstraint["kind"]) =>
    post<TaskConstraint>(`/tasks/${id}/constraints`, { text, kind }),
  // Edit a constraint (text + allow/deny).
  updateConstraint: (id: string, constraintId: string, text: string, kind: TaskConstraint["kind"]) =>
    patch<TaskConstraint>(`/tasks/${id}/constraints/${constraintId}`, { text, kind }),
  // Delete a constraint.
  deleteConstraint: (id: string, constraintId: string) =>
    del<{ ok: boolean }>(`/tasks/${id}/constraints/${constraintId}`),

  // ---- Task-level asset interception/allow rules (overview) ----
  taskInterceptRules: (id: string) =>
    get<{ rules: AssetInterceptRule[] | null }>(`/tasks/${id}/intercept-rules`).then((r) => arr(r.rules)),
  createTaskInterceptRule: (id: string, rule: AssetInterceptRuleInput) =>
    post<AssetInterceptRule>(`/tasks/${id}/intercept-rules`, rule),
  updateTaskInterceptRule: (id: string, ruleId: number, rule: AssetInterceptRuleInput) =>
    put<AssetInterceptRule>(`/tasks/${id}/intercept-rules/${ruleId}`, rule),
  deleteTaskInterceptRule: (id: string, ruleId: number) =>
    del<{ deleted: boolean }>(`/tasks/${id}/intercept-rules/${ruleId}`),
  toggleTaskInterceptRule: (id: string, ruleId: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/tasks/${id}/intercept-rules/${ruleId}/toggle`, { enabled }),

  // Test scope list of this task (including scopes inherited from source tasks).
  taskScope: (id: string) => get<{ scope: TaskScopeRow[] }>(`/tasks/${id}/scope`),
  // Manually add one test scope row (kind=company/root_domain/subdomain/ip/cidr).
  addTaskScope: (id: string, kind: string, value: string, reason?: string) =>
    post<TaskScopeRow>(`/tasks/${id}/scope`, { kind, value, reason }),
  // Delete one test scope row of this task.
  deleteTaskScope: (id: string, scopeId: number) => del<{ ok: boolean }>(`/tasks/${id}/scope/${scopeId}`),
  // Intents / facts / findings of an asset within this task (for the coverage graph node drawer).
  taskAssetRefs: (id: string, assetId: number) => get<CoverageAssetRefs>(`/tasks/${id}/asset-refs?asset_id=${assetId}`),

  // ---- workspace file manager (workDir) ----
  workspaceList: (path = "") => get<WorkspaceListing>(`/workspace/list?path=${encodeURIComponent(path)}`),
  workspaceRead: (path: string) => get<WorkspaceFile>(`/workspace/read?path=${encodeURIComponent(path)}`),
  workspaceWrite: (path: string, content: string) =>
    post<{ ok: boolean; path: string }>(`/workspace/write`, { path, content }),
  workspaceMkdir: (path: string) => post<{ ok: boolean; path: string }>(`/workspace/mkdir`, { path }),
  workspaceDelete: (path: string) => del<{ ok: boolean }>(`/workspace/delete?path=${encodeURIComponent(path)}`),
  workspaceUpload: async (dir: string, files: File[]) => {
    if (MOCK) return { uploaded: files.length };
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const token = getToken();
    const r = await fetch(`/api/workspace/upload?path=${encodeURIComponent(dir)}`, {
      method: "POST",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: fd,
    });
    if (!r.ok) throw new Error(t("Upload failed: {error}", { error: r.status }));
    return r.json() as Promise<{ uploaded: number }>;
  },
  workspaceDownload: async (path: string) => {
    let blob: Blob;
    if (MOCK) {
      blob = new Blob([`(demo) Sample download content of ${path}.`], { type: "text/plain" });
    } else {
      const token = getToken();
      const r = await fetch(`/api/workspace/download?path=${encodeURIComponent(path)}`, {
        headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      });
      if (!r.ok) throw new Error(t("Download failed: {error}", { error: r.status }));
      blob = await r.blob();
    }
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objUrl;
    a.download = path.split("/").pop() || "download";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(objUrl);
  },

  // ---- assets ----
  // Server-side paginated: pass limit/offset, get back the page + full match total.
  assets: (type = "", limit = 50, offset = 0, companyId: number | null = null) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?type=${type}&limit=${limit}&offset=${offset}${companyId ? `&company_id=${companyId}` : ""}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  searchAssets: (dsl: string, type = "", limit = 50, offset = 0, companyId: number | null = null) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?dsl=${encodeURIComponent(dsl)}${type ? `&type=${encodeURIComponent(type)}` : ""}&limit=${limit}&offset=${offset}${companyId ? `&company_id=${companyId}` : ""}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  assetCounts: (taskId = "") =>
    get<Record<string, number>>(`/assets/counts${taskId ? `?task_id=${encodeURIComponent(taskId)}` : ""}`),
  deleteAssets: (ids: number[]) =>
    http<{ deleted: number }>("/assets", { method: "DELETE", body: JSON.stringify({ ids }) }),
  // task-scoped view of the same endpoint — server-side paginated like `assets`
  taskAssets: (taskId: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  // DSL search scoped to a task — the backend forces the task_id filter, so it
  // always stays within that task's assets (same DSL grammar as `searchAssets`).
  searchTaskAssets: (taskId: string, dsl: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&dsl=${encodeURIComponent(dsl)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  attachTaskAssets: (taskId: string, assetIds: number[], sourceSummary: string) =>
    post<TaskAssetMutation>(`/tasks/${taskId}/assets`, {
      asset_ids: assetIds,
      source_summary: sourceSummary,
    }),
  registerTaskAssetScopes: (taskId: string, scope: CompanyScopeRule[]) =>
    post<TaskAssetScopeMutation>(`/tasks/${taskId}/assets`, { scope }),
  detachTaskAsset: (taskId: string, assetId: number) => del<{ detached: number }>(`/tasks/${taskId}/assets/${assetId}`),
  taskIntentAssets: (taskId: string) =>
    get<{ assets: IntentAsset[] }>(`/tasks/${taskId}/intent-assets`).then((r) => arr(r.assets)),

  // ---- companies (company + asset scope; the single source of ownership) ----
  companies: () => get<Company[]>("/companies").then(arr),
  createCompany: (name: string, scope: CompanyScopeRule[]) =>
    post<{ id: number; created: boolean; scope_added?: number; scope_invalid?: number; scope_errors?: string[] }>(
      "/companies",
      {
        name,
        scope,
      },
    ),
  addCompanyScope: (id: number, scope: CompanyScopeRule[], reason = "") =>
    post<CompanyScopeMutation>(`/companies/${id}/scope`, {
      scope,
      reason,
    }),
  updateCompanyScope: (id: number, scope: CompanyScopeRule[], reason = "") =>
    post<CompanyScopeMutation>(`/companies/${id}/scope`, {
      scope,
      reason,
      reset: true,
    }),
  deleteCompany: (id: number, deleteAssets = false) =>
    http<{ deleted: number; assets_deleted: number }>(`/companies/${id}`, {
      method: "DELETE",
      body: JSON.stringify({ delete_assets: deleteAssets }),
    }),

  // ---- exploration (per task) ----
  frontier: (task?: string) => get<TaskNode[]>(`/exploration/frontier${tq(task)}`).then(arr),
  findings: (task?: string, company?: string) => {
    const p = new URLSearchParams();
    if (task) p.set("task", task);
    if (company) p.set("company", company);
    const qs = p.toString();
    return get<Finding[]>(`/exploration/findings${qs ? `?${qs}` : ""}`).then(arr);
  },
  findingsPage: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingsPage>(`/exploration/findings?${p.toString()}`);
  },
  findingGroups: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingGroupsPage>(`/exploration/findings/groups?${p.toString()}`);
  },
  // findingAssetTree fetches the left-side tree of the "by asset" view: only assets with
  // findings and their ancestors, nodes carrying subtree aggregate counts. Not paginated — the tree is a navigation structure, fetched in one go.
  findingAssetTree: (q: Omit<FindingQuery, "page" | "pageSize">) =>
    get<FindingAssetTree>(`/exploration/findings/asset-tree?${findingFilterParams(q).toString()}`),
  findingStats: (company?: string) =>
    get<FindingStats>(`/exploration/findings/stats${company ? `?company=${encodeURIComponent(company)}` : ""}`),
  // exportFindings triggers the findings page export and downloads the file. scope=selected
  // sends ids (a finding_id list); scope=filtered sends the current filters (the FindingQuery filter fields); scope=all ignores filters.
  exportFindings: async (opts: {
    format: "md-single" | "md-zip" | "csv" | "json";
    scope: "filtered" | "all" | "selected";
    filters?: Omit<FindingQuery, "page" | "pageSize">;
    ids?: string[];
  }) => {
    const p = new URLSearchParams({ format: opts.format, scope: opts.scope });
    if (opts.scope === "selected") {
      p.set("ids", (opts.ids ?? []).join(","));
    } else if (opts.scope === "filtered" && opts.filters) {
      for (const [k, v] of findingFilterParams(opts.filters)) p.set(k, v);
    }
    const token = getToken();
    const r = await fetch(`/api/exploration/findings/export?${p.toString()}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(t("Export failed: {error}", { error: r.status }));
    const blob = await r.blob();
    // Prefer the backend's Content-Disposition for the filename; fall back to a default name.
    const disp = r.headers.get("Content-Disposition") ?? "";
    const m = disp.match(/filename="?([^"]+)"?/);
    const filename = m?.[1] ?? `findings-export`;
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
  getFinding: (id: string, contextTaskId?: string) =>
    get<Finding>(
      `/exploration/findings/${id}${contextTaskId ? `?context_task=${encodeURIComponent(contextTaskId)}` : ""}`,
    ),
  findingTraffic: (id: string, contextTask?: string) =>
    get<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  bindFindingTraffic: (id: string, traffic_refs: TrafficEvidenceRef[], contextTask?: string) =>
    post<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { traffic_refs },
    ),
  editFindingTraffic: (
    id: string,
    bindingId: string,
    version: number,
    fields: { role: TrafficEvidenceRole; note: string },
    contextTask?: string,
  ) =>
    patch<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version, ...fields },
    ),
  removeFindingTraffic: (id: string, bindingId: string, version: number, contextTask?: string) =>
    del<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version },
    ),
  orderFindingTraffic: (id: string, binding_ids: string[], version: number, contextTask?: string) =>
    http<FindingTraffic>(
      `/exploration/findings/${id}/traffic/order${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { method: "PUT", body: JSON.stringify({ binding_ids, version }) },
    ),
  findingTrafficDetail: (id: string, bindingId: string, contextTask?: string) =>
    get<FindingTrafficDetail>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  findingTrafficBody: (
    id: string,
    bindingId: string,
    side: "request" | "response",
    offset: number,
    contextTask?: string,
  ) =>
    get<EvidenceBodyPreview>(
      `/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&offset=${offset}${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  downloadFindingTrafficBody: async (
    id: string,
    bindingId: string,
    side: "request" | "response",
    contextTask?: string,
  ) => {
    const token = getToken();
    const response = await fetch(
      `/api/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&download=1${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { headers: token ? { Authorization: `Bearer ${token}` } : {} },
    );
    if (!response.ok) {
      const error = await response.json().catch(() => ({ error: t("Download failed") }));
      throw new Error(error.error ?? t("Download failed"));
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `evidence-${bindingId}-${side}.bin`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
  // Vulnerability lineage: the subgraph (nodes + edges) from the vulnerability node back to the task's initial node.
  findingLineage: (id: string) => get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/findings/${id}/lineage`),
  setFindingStatus: (id: string, status: FindingStatus) => patch<Finding>(`/exploration/findings/${id}`, { status }),
  setFindingReportState: (id: string, report_state: FindingReportState) =>
    patch<Finding>(`/exploration/findings/${id}`, { report_state }),
  // Bulk triage: one transaction server-side, with a per-id result. Unknown ids
  // come back as found=false instead of failing the whole batch.
  bulkSetFindingStatus: (ids: string[], status: FindingStatus) =>
    post<{ updated: number; missing: number; results: { id: number; found: boolean; changed: boolean }[] }>(
      "/exploration/findings/bulk-status",
      { ids: ids.map(Number), status },
    ),
  bulkSetFindingReportState: (ids: string[], report_state: FindingReportState) =>
    post<{ updated: number; missing: number; results: { id: number; found: boolean; changed: boolean }[] }>(
      "/exploration/findings/bulk-report-state",
      { ids: ids.map(Number), report_state },
    ),
  setFindingSeverity: (id: string, severity: Severity) => patch<Finding>(`/exploration/findings/${id}`, { severity }),
  // Save a vulnerability's name/class/severity in one call (inline edit in the findings list); only present fields are sent.
  updateFinding: (
    id: string,
    fields: {
      name?: string;
      vulnclass?: string;
      severity?: Severity;
      status?: FindingStatus;
      report_state?: FindingReportState;
    },
  ) => patch<Finding>(`/exploration/findings/${id}`, fields),
  // Delete a vulnerability: removes the findings record + the source exploration node (gone from the findings list, the task findings tab, and the exploration graph together).
  deleteFinding: (id: string) => del<{ deleted: boolean; id: number }>(`/exploration/findings/${id}`),
  findingRetests: (id: string) =>
    get<{ retests: FindingRetest[] }>(`/exploration/findings/${encodeURIComponent(id)}/retests`).then((r) =>
      arr(r.retests),
    ),
  activeFindingRetests: () =>
    get<{ retests: ActiveFindingRetest[] }>("/exploration/findings/retests/active").then((r) => arr(r.retests)),
  startFindingRetest: (id: string, notes: string) =>
    post<{ retest: FindingRetest; created: boolean }>(`/exploration/findings/${encodeURIComponent(id)}/retests`, {
      notes,
    }),
  deepenFinding: (id: string, description: string) =>
    post<FindingDeepenResponse>(`/exploration/findings/${id}/deepen`, { description }),
  intents: (task?: string) => get<TaskNode[]>(`/exploration/intents${tq(task)}`).then(arr),
  tokenStats: (task?: string) =>
    get<{ workers: TokenUsage[]; sessions: SessionTokenUsage[]; total: TokenTotal }>(
      `/exploration/tokens${tq(task)}`,
    ).then((r) => ({
      workers: arr(r.workers),
      sessions: arr(r.sessions),
      total: r.total,
    })),
  tokenDaily: (days = 30) => get<DailyTokenBucket[]>(`/tokens/daily?days=${days}`).then(arr),
  conversationTokens: () =>
    get<ConvTokenSummary[]>("/tokens/conversations")
      .then(arr)
      .catch(() => [] as ConvTokenSummary[]),
  explorationGraph: (task?: string) => get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/graph${tq(task)}`),
  // Broadcast board: exploration nodes paginated by creation order on the server (newest first by default).
  explorationNodes: (task: string, query: ExplorationNodeQuery = {}) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    q.set("page", String(query.page ?? 1));
    q.set("size", String(query.size ?? 20));
    if (query.kinds?.length) q.set("kind", query.kinds.join(","));
    if (query.states?.length) q.set("state", query.states.join(","));
    if (query.q?.trim()) q.set("q", query.q.trim());
    if (query.order === "asc") q.set("order", "asc");
    return get<ExplorationNodePage>(`/exploration/nodes?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      total: r.total ?? 0,
      page: r.page ?? 1,
      size: r.size ?? query.size ?? 20,
      edges: arr(r.edges),
      refs: r.refs ?? {},
      assets: r.assets ?? {},
    }));
  },
  activity: (task?: string, opts?: { intent?: string; since?: number; limit?: number }) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    if (opts?.intent) q.set("intent", opts.intent);
    if (opts?.since) q.set("since", String(opts.since));
    if (opts?.limit) q.set("limit", String(opts.limit));
    return get<{ items: Activity[]; cursor: number }>(`/exploration/activity?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      cursor: r.cursor ?? 0,
    }));
  },
  activityDetail: (id: number, task?: string) => get<{ detail: string }>(`/exploration/activity/${id}${tq(task)}`),
  // Reverse-paginated session history. session = "main" | "plan" | "intent:<id>".
  // before=0 → latest page; before=<id> → the older page ending before that id.
  // snapshotCursor is the TASK-level max id at query time — open the task SSE at
  // since=snapshotCursor so history (id≤cursor) and the live tail (id>cursor) meet
  // gap-free. hasMore = still-older steps exist (drives scroll-up loading).
  activityHistory: (task: string, session: string, before = 0, limit = 200) => {
    const q = new URLSearchParams({ session, limit: String(limit) });
    if (task) q.set("task", task);
    if (before > 0) q.set("before", String(before));
    return get<{ items: Activity[]; snapshot_cursor: number; earliest_cursor: number; has_more: boolean }>(
      `/exploration/activity/history?${q.toString()}`,
    ).then((r) => ({
      items: arr(r.items),
      snapshotCursor: r.snapshot_cursor ?? 0,
      earliestCursor: r.earliest_cursor ?? 0,
      hasMore: !!r.has_more,
    }));
  },
  // Paged worker (intent) session list — reaches past the legacy fixed 300 cap.
  // before=0 → newest page; before=<id> → older page. has_more = older intents exist.
  intentsPage: (task: string, before = 0, limit = 300) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (task) q.set("task", task);
    q.set("before", String(before > 0 ? before : 0));
    q.set("page", "1"); // marker so the backend returns the paged {items,has_more} shape
    return get<{ items: TaskNode[]; has_more: boolean }>(`/exploration/intents?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      hasMore: !!r.has_more,
    }));
  },

  // Main-agent conversation segments of a task. Each segment is a resettable session
  // (clean transcript/context) over the same task; `current` is the writable one.
  mainSessions: (task: string) =>
    get<{ sessions: { seq: number; created_at: string }[]; current: number }>(
      `/exploration/main-sessions${tq(task)}`,
    ).then((r) => ({ sessions: arr(r.sessions), current: r.current ?? 0 })),
  // Start a fresh main-agent session segment (does not touch the task's graph/assets/goal).
  newMainSession: (task: string) =>
    post<{ seq: number; created_at: string; current: number }>(`/exploration/main-session/new${tq(task)}`),

  // ---- traffic / audit / report / chat ----
  audit: (task?: string) => get<Audit>(`/audit${tq(task)}`),
  traffic: (
    page = 0,
    size = 100,
    host = "",
    method = "",
    q = "",
    opts: {
      body?: string;
      path?: string;
      status?: string;
      rewritten?: string;
      respMin?: string;
      respMax?: string;
      sort?: string;
      order?: string;
      company?: number | null;
    } = {},
  ) =>
    get<TrafficResp>(
      `/traffic?page=${page}&size=${size}` +
        (host ? `&host=${encodeURIComponent(host)}` : "") +
        (method && method !== "all" ? `&method=${encodeURIComponent(method)}` : "") +
        (q ? `&q=${encodeURIComponent(q)}` : "") +
        (opts.body ? `&body=${encodeURIComponent(opts.body)}` : "") +
        (opts.path ? `&path=${encodeURIComponent(opts.path)}` : "") +
        (opts.status && opts.status !== "all" ? `&status=${encodeURIComponent(opts.status)}` : "") +
        (opts.rewritten && opts.rewritten !== "all" ? `&rewritten=${encodeURIComponent(opts.rewritten)}` : "") +
        (opts.respMin ? `&resp_min=${encodeURIComponent(opts.respMin)}` : "") +
        (opts.respMax ? `&resp_max=${encodeURIComponent(opts.respMax)}` : "") +
        (opts.sort ? `&sort=${encodeURIComponent(opts.sort)}` : "") +
        (opts.order ? `&order=${encodeURIComponent(opts.order)}` : "") +
        (opts.company ? `&company=${opts.company}` : ""),
    ),
  trafficExchange: (id: string) => get<TrafficDetail>(`/traffic/exchange?id=${encodeURIComponent(id)}`),
  // One page of a WebSocket/SSE exchange's messages, in order.
  trafficStream: (id: string, offset = 0, limit = 50, direction: TrafficStreamDirection = "") =>
    get<TrafficStreamPage>(
      `/traffic/stream?exchange=${encodeURIComponent(id)}&offset=${offset}&limit=${limit}${direction ? `&direction=${direction}` : ""}`,
    ),
  // Raw bytes of one stored blob (a full message payload or an oversized body).
  // The JSON-only `get` cannot carry binary, hence the direct fetch.
  trafficBlob: async (hash: string) => {
    if (MOCK) throw new Error(t("Blob download is not available in mock mode"));
    const token = getToken();
    const r = await fetch(`/api/traffic/blob?hash=${encodeURIComponent(hash)}`, {
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    });
    if (!r.ok) throw new Error(t("Blob download failed: {error}", { error: r.status }));
    return new Uint8Array(await r.arrayBuffer());
  },
  // Re-sends an edited request through the proxy (bypasses capture rewrite rules
  // unless req.apply_rules is true). Errors carry the HTTP status (ApiError):
  // 413 body too large, 502 proxy/upstream, 503 capture off, 504 timeout.
  trafficReplay: async (req: TrafficReplayRequest) => {
    if (MOCK) throw new Error(t("Replay is not available in mock mode"));
    return post<TrafficReplayResult>(`/traffic/replay`, {
      ...req,
      apply_rules: Boolean(req.apply_rules),
    });
  },
  // Imports a raw HAR 1.2 JSON document into the traffic store.
  trafficImportHAR: async (rawJSON: string): Promise<TrafficHARImportResult> => {
    if (MOCK) throw new Error(t("HAR import is not available in mock mode"));
    return http<TrafficHARImportResult>(`/traffic/import/har`, {
      method: "POST",
      body: rawJSON,
    });
  },
  // Exports filtered traffic as a HAR 1.2 file download and returns truncation metadata.
  trafficExportHAR: async (
    opts: {
      host?: string;
      method?: string;
      q?: string;
      body?: string;
      path?: string;
      status?: string;
      rewritten?: string;
      respMin?: string;
      respMax?: string;
    } = {},
  ): Promise<TrafficHARExportMeta> => {
    if (MOCK) throw new Error(t("HAR export is not available in mock mode"));
    const qs = new URLSearchParams();
    if (opts.host) qs.set("host", opts.host);
    if (opts.method && opts.method !== "all") qs.set("method", opts.method);
    if (opts.q) qs.set("q", opts.q);
    if (opts.body) qs.set("body", opts.body);
    if (opts.path) qs.set("path", opts.path);
    if (opts.status && opts.status !== "all") qs.set("status", opts.status);
    if (opts.rewritten && opts.rewritten !== "all") qs.set("rewritten", opts.rewritten);
    if (opts.respMin) qs.set("resp_min", opts.respMin);
    if (opts.respMax) qs.set("resp_max", opts.respMax);
    const suffix = qs.toString();
    const token = getToken();
    const r = await fetch(`/api/traffic/export/har${suffix ? `?${suffix}` : ""}`, {
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    });
    if (r.status === 401) {
      if (typeof window !== "undefined") {
        localStorage.removeItem("artex_token");
        document.cookie = `artex_token=; path=/; max-age=0; SameSite=Lax${window.location.protocol === "https:" ? "; Secure" : ""}`;
        window.location.href = "/login";
      }
      throw new Error(t("Unauthorized"));
    }
    if (!r.ok) {
      let msg = String(r.status);
      try {
        const payload = (await r.json()) as { error?: unknown };
        if (typeof payload.error === "string" && payload.error.trim()) msg = payload.error.trim();
      } catch {
        // Keep status fallback.
      }
      throw new ApiError(t("HAR export failed: {error}", { error: msg }), r.status);
    }
    const blob = await r.blob();
    const exported = Number(r.headers.get("X-ARTEX-HAR-Exported") ?? "0") || 0;
    const matched = Number(r.headers.get("X-ARTEX-HAR-Matched") ?? "0") || 0;
    const truncated = r.headers.get("X-ARTEX-HAR-Truncated") === "true";
    const truncatedReason = r.headers.get("X-ARTEX-HAR-Truncated-Reason") ?? undefined;
    const objectUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objectUrl;
    a.download = "artex-traffic.har";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(objectUrl);
    return { exported, matched, truncated, truncatedReason };
  },
  trafficHosts: () => get<{ hosts: TrafficHost[] }>(`/traffic/hosts`),
  trafficDeleteHost: (host: string) => del<{ deleted: number }>(`/traffic?host=${encodeURIComponent(host)}`),
  trafficDeleteHosts: (hosts: string[]) => del<{ deleted: number }>(`/traffic/hosts`, { hosts }),
  // Purges every exchange and compacts the index; `reclaimed` is the bytes of
  // index handed back to the filesystem. Evidence bound to findings is kept.
  trafficDeleteAll: () => del<{ deleted: number; reclaimed: number }>(`/traffic/all`),

  // ---- capture-proxy constrained Go tampering hooks (P4.2, admin-only) ----
  trafficHooks: () => get<TamperHooksListResp>(`/traffic/hooks`),
  createTrafficHook: (body: TamperHookInput) => post<TamperHook>(`/traffic/hooks`, { ...body, enabled: false }),
  updateTrafficHook: (id: number, body: TamperHookInput) => put<TamperHook>(`/traffic/hooks/${id}`, body),
  deleteTrafficHook: (id: number) => del<{ deleted: boolean }>(`/traffic/hooks/${id}`),
  toggleTrafficHook: (id: number, enabled: boolean) => post<TamperHook>(`/traffic/hooks/${id}/toggle`, { enabled }),
  trafficHookVersions: (id: number) => get<{ versions: TamperHookVersion[] }>(`/traffic/hooks/${id}/versions`),
  rollbackTrafficHook: (id: number, version: number) => post<TamperHook>(`/traffic/hooks/${id}/rollback`, { version }),
  dryRunTrafficHook: (body: TamperDryRunRequest) => post<TamperDryRunResult>(`/traffic/hooks/dry-run`, body),

  // ---- app settings (runtime toggles) ----
  settings: () => get<Settings>(`/settings`),
  setSettings: (patch: Partial<Settings>) => put<Settings>(`/settings`, patch),
  noiseStatus: () => get<import("@/lib/types").NoiseStatus>(`/settings/noise`),
  // Run a real "test" search with the given (or saved) config to verify it works.
  testWebSearch: (patch: {
    web_search_backend?: string;
    web_search_proxy?: string;
    brave_search_api_key?: string;
    tavily_search_api_key?: string;
    keenable_search_api_key?: string;
  }) => post<{ ok: boolean; error?: string; count?: number; backend?: string }>(`/settings/web-search/test`, patch),

  // ---- Vulnerability IM push ----
  // Channels are multi-instance resources (several bots of the same kind, each with its own
  // filter rules), so they form their own group instead of the flat settings key/value store.
  notifyMeta: () => get<NotificationMeta>(`/notify/meta`),
  notifyChannels: () => get<{ channels: NotificationChannel[] }>(`/notify/channels`).then((r) => arr(r.channels)),
  notifyCreateChannel: (payload: {
    name: string;
    kind: string;
    enabled?: boolean;
    mode?: string;
    config: Record<string, unknown>;
    filter?: NotificationFilter;
    rate_per_min?: number;
  }) => post<{ id: number }>(`/notify/channels`, payload),
  // PATCH semantics: submit only the fields to change. Passing a masked config value back as-is means "keep the current value".
  notifyUpdateChannel: (
    id: number,
    payload: {
      name?: string;
      kind?: string;
      enabled?: boolean;
      mode?: string;
      config?: Record<string, unknown>;
      filter?: NotificationFilter;
      rate_per_min?: number;
    },
  ) => patch<{ id: number }>(`/notify/channels/${id}`, payload),
  notifyDeleteChannel: (id: number) => del<{ ok: boolean }>(`/notify/channels/${id}`),
  // Send a test message synchronously; on failure the backend returns the channel's raw error for configuration troubleshooting.
  notifyTestChannel: (id: number) => post<{ ok: boolean; latency_ms: number }>(`/notify/channels/${id}/test`),
  notifyDeliveries: (q: { channelId?: number; state?: string; page?: number; pageSize?: number } = {}) => {
    const p = new URLSearchParams();
    if (q.channelId) p.set("channel_id", String(q.channelId));
    if (q.state) p.set("state", q.state);
    p.set("page", String(q.page ?? 1));
    p.set("page_size", String(q.pageSize ?? 50));
    return get<{ deliveries: NotificationDelivery[]; total: number; page: number; page_size: number }>(
      `/notify/deliveries?${p.toString()}`,
    ).then((r) => ({ ...r, deliveries: arr(r.deliveries) }));
  },
  notifyRetryDelivery: (id: number) => post<{ ok: boolean }>(`/notify/deliveries/${id}/retry`),

  // ---- Inbound chat bridge ----
  // One bridge per chat app kind. PUT semantics: omitted fields keep their stored value, and a masked
  // config value sent back as-is keeps the stored secret.
  chatBridges: () => get<ChatBridge[]>(`/chat-bridges`).then(arr),
  chatBridgeSave: (
    kind: string,
    payload: {
      enabled?: boolean;
      config?: Record<string, unknown>;
      allowed_chats?: string[];
      allowed_users?: string[];
      share_text?: boolean;
    },
  ) => put<ChatBridge>(`/chat-bridges/${encodeURIComponent(kind)}`, payload),
  // Asks the chat app which bot the stored token belongs to; sends no message.
  chatBridgeTest: (kind: string) =>
    post<{ ok: boolean; bot: ChatBridgeIdentity; latency_ms: number }>(
      `/chat-bridges/${encodeURIComponent(kind)}/test`,
    ),
  report: async (task?: string) => {
    if (MOCK) return mockReport(task);
    const token = getToken();
    const r = await fetch(`/api/report${tq(task)}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(t("Report failed: {error}", { error: r.status }));
    return r.text();
  },
  chatMentions: (kind: string, query: string, signal?: AbortSignal, cursor = "") =>
    http<{ items: ChatMention[]; next_cursor?: string }>(
      `/chat/mentions?${new URLSearchParams({ kind, q: query, cursor })}`,
      { signal },
    ),
  chat: (message: string, task?: string, attachments?: ChatAttachment[], seg?: number) =>
    post<{ reply: string; mode: string }>(`/chat${tq(task)}`, { message, attachments, seg }),
  chatStatus: (taskId: string) => get<{ running: boolean }>(`/tasks/${taskId}/chat/status`),
  // Option 1, file upload: lands in the session/task working directory uploads/, returning a relative path the agent can Read.
  chatUpload: async (scope: "task" | "session" | "staging", id: string, files: File[]) => {
    const totalSize = files.reduce((total, file) => total + file.size, 0);
    if (totalSize > MAX_CHAT_UPLOAD_BYTES) {
      throw new Error(t("Files exceed the 512 MiB upload limit (combined size)."));
    }
    if (MOCK)
      return {
        attachments: files.map((f) => ({
          name: f.name,
          path: `uploads/${f.name}`,
          size: f.size,
          abs: `/mock/${f.name}`,
        })),
      };
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const token = getToken();
    const r = await fetch(`/api/chat/upload?scope=${scope}&id=${encodeURIComponent(id)}`, {
      method: "POST",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: fd,
    });
    if (!r.ok) throw new Error(t("Upload failed: {error}", { error: `${r.status} ${await r.text()}` }));
    return r.json() as Promise<{ attachments: ChatAttachment[] }>;
  },
  stopChat: (taskId: string) => post<{ status: string }>(`/tasks/${taskId}/chat/stop`, {}),
  gc: (ttl = 86400) => post<{ removed: number }>(`/gc?ttl=${ttl}`, {}),

  // ---- LLM ----
  getLLM: () =>
    get<{
      configured: boolean;
      provider: string;
      model: string;
      base_url: string;
      proxy?: string;
      key_set: boolean;
      rate_per_second?: number;
      rate_per_minute?: number;
      context_window_k?: number;
      thinking_type?: string;
      reasoning_effort?: string;
    }>("/llm"),
  setLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    rate_per_second = 0,
    rate_per_minute = 0,
    proxy = "",
    context_window_k = 0,
  ) => post("/llm", { provider, model, base_url, proxy, api_key, rate_per_second, rate_per_minute, context_window_k }),
  testLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    proxy = "",
    thinking_type = "",
    reasoning_effort = "",
    profile_id?: number,
    streaming = true, // test with the profile's real streaming mode so "streaming works, non-streaming does not" never leaks into conversations
    session_header_key = "", // non-empty = the test request also carries this custom session header (value is a one-off session id)
    user_agent = "", // non-empty = the test overrides the User-Agent header with this value
    custom_headers = "",
    max_tokens_field?: string, // ""=max_tokens | "max_completion_tokens"; omitted = the stored profile's choice
  ) =>
    // reply = the model's actual reply (truncated); the backend marks a profile that replies with nothing as failed
    post<{ ok: boolean; error?: string; latency_ms?: number; model?: string; reply?: string }>("/llm/test", {
      provider,
      model,
      base_url,
      proxy,
      api_key,
      thinking_type,
      reasoning_effort,
      profile_id,
      streaming,
      session_header_key,
      user_agent,
      custom_headers,
      max_tokens_field,
    }),
  llmProfiles: () => get<{ profiles: LLMProfile[] }>("/llm/profiles").then((r) => arr(r.profiles)),
  saveLLMProfile: (p: {
    id?: number; // omit/0 = create; set = update that profile
    name: string;
    format: string;
    model: string;
    base_url?: string;
    proxy?: string;
    api_key?: string; // blank on update keeps the existing key
    rate_per_second?: number;
    rate_per_minute?: number;
    context_window_k?: number;
    // Cost ledger, EUR per 1M tokens; 0 = unset. Sent on every save, which rewrites all four.
    price_input_per_m?: number;
    price_output_per_m?: number;
    price_cache_read_per_m?: number;
    price_cache_write_per_m?: number;
    thinking_type?: string; // ""(not sent)|"disabled"|"enabled"
    reasoning_effort?: string; // ""(not sent)|"low"|"medium"|"high"|"xhigh"|"max"
    priority?: number; // pool order position; higher is used first
    pool_exclude?: boolean; // true = not a failover target
    streaming?: boolean; // true (default) = streaming | false = non-streaming
    max_tokens?: number; // output cap per reply; 0 = not sent, the server default decides
    max_tokens_field?: string; // ""=max_tokens (default) | "max_completion_tokens" (openai format only)
    session_header_key?: string; // non-empty = send this HTTP header on every request, value = the current session id; "" = not sent
    user_agent?: string; // non-empty = override the User-Agent header on every request; "" = keep the default UA
    custom_headers?: string; // static Bedrock gateway headers; values are write-only
    clear_custom_headers?: boolean;
    retry?: LLMRetryOverride; // this profile's retry override; all zeros = follow the global retry policy
  }) => post<{ id: number }>("/llm/profiles", p),
  deleteLLMProfile: (id: string) => del<{ deleted: number }>(`/llm/profiles/${id}`),
  activateLLMProfile: (id: string) => post<{ ok: boolean }>("/llm/profiles/active", { id: Number(id) }),
  // The pool chain's actual order + each profile's breaker state.
  llmPool: () => get<LLMPoolStatus>("/llm/pool"),
  // Clear the breaker so the next call retries this profile immediately; no id = clear all.
  resetLLMPool: (id?: string) => post<LLMPoolStatus>("/llm/pool/reset", { id: id ? Number(id) : 0 }),
  // Global retry policy (count + interval for each of the five layers). All zeros = built-in defaults everywhere.
  llmRetryPolicy: () => get<LLMRetryPolicy>("/llm/retry-policy"),
  saveLLMRetryPolicy: (p: LLMRetryPolicy) => post<LLMRetryPolicy>("/llm/retry-policy", p),
  fetchLLMModels: (provider: string, base_url: string, api_key: string, proxy = "", profile_id?: number) =>
    post<{ ok: boolean; error?: string; models?: string[] }>("/llm/models", {
      provider,
      base_url,
      api_key,
      proxy,
      profile_id,
    }),

  // ---- agents ----
  agents: () => get<{ agents: Agent[] }>("/agents").then((r) => arr(r.agents)),
  getAgent: (key: string) => get<AgentDetail>(`/agents/${key}`),
  createAgent: (key: string, name: string, description = "") => post<Agent>("/agents", { key, name, description }),
  updateAgent: (key: string, name: string, description = "") =>
    patch<{ ok: boolean }>(`/agents/${key}`, { name, description }),
  deleteAgent: (key: string) => del<{ deleted: string }>(`/agents/${key}`),

  // ---- conversations (chat page) ----
  conversations: () => get<{ conversations: Conversation[] }>("/conversations").then((r) => arr(r.conversations)),
  createConversation: (agent_key: string, title = "", llm_profile_id?: number | null) =>
    post<Conversation>("/conversations", { agent_key, title, llm_profile_id: llm_profile_id ?? null }),
  updateConversation: (id: number, input: { title?: string; pinned?: boolean }) =>
    patch<Conversation>(`/conversations/${id}`, input),
  renameConversation: (id: number, title: string) => patch<Conversation>(`/conversations/${id}`, { title }),
  pinConversation: (id: number, pinned: boolean) => patch<Conversation>(`/conversations/${id}`, { pinned }),
  updateConversationProfile: (id: number, llm_profile_id: number | null) =>
    patch<{ ok: boolean }>(`/conversations/${id}/profile`, { llm_profile_id }),
  deleteConversation: (id: number) => del<{ deleted: number }>(`/conversations/${id}`),
  deleteConversations: (ids: number[]) =>
    post<{ items: { id: number; ok: boolean; error?: string }[] }>("/conversations/delete/batch", { ids }),
  // Incremental tail: steps after `since` (id ASC) — live poll + post-send fetch.
  conversationMessages: (id: number, since = 0) =>
    get<{ items: Activity[]; cursor: number; running: boolean }>(`/conversations/${id}/messages?since=${since}`).then(
      (r) => ({ items: arr(r.items), cursor: r.cursor ?? 0, running: !!r.running }),
    ),
  // Reverse pagination: the latest `limit` steps (before=0) or the page of older
  // steps ending before id `before`. hasMore = still-older steps exist.
  conversationHistory: (id: number, before = 0, limit = 200) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (before > 0) q.set("before", String(before));
    return get<{ items: Activity[]; cursor: number; running: boolean; hasMore: boolean }>(
      `/conversations/${id}/messages?${q.toString()}`,
    ).then((r) => ({ items: arr(r.items), cursor: r.cursor ?? 0, running: !!r.running, hasMore: !!r.hasMore }));
  },
  conversationMsgDetail: (id: number, seq: number) =>
    get<{ detail: string }>(`/conversations/${id}/messages/${seq}`).then((r) => r.detail ?? ""),
  sendConversationMessage: (id: number, message: string, attachments?: ChatAttachment[]) =>
    post<{ status: string }>(`/conversations/${id}/messages`, { message, attachments }),
  stopConversation: (id: number) => post<{ status: string }>(`/conversations/${id}/stop`, {}),
  saveAgentPrompt: (key: string, template: string, note = "") =>
    put<{ version: number }>(`/agents/${key}/prompt`, { template, note }),
  resetAgentPrompt: (key: string) => post<{ version: number }>(`/agents/${key}/prompt/reset`, {}),
  // Wrap-up prompt (the settlement prompt for timeout/step exhaustion); an empty prompt
  // clears the override and uses the built-in default; omitting max_turns leaves it untouched, passing 0 uses the built-in default turn count
  saveAgentWrapup: (key: string, prompt: string, maxTurns?: number) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup`, { prompt, max_turns: maxTurns }),
  resetAgentWrapup: (key: string) =>
    post<{ ok: boolean; wrapup_default: string; wrapup_max_turns_default: number }>(`/agents/${key}/wrapup/reset`, {}),
  // Task-level timeout wrap-up prompt (worker/planner only); an empty prompt clears the override and uses the built-in default
  saveAgentTaskTimeoutWrapup: (key: string, prompt: string, maxTurns?: number) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup/task-timeout`, { prompt, max_turns: maxTurns }),
  resetAgentTaskTimeoutWrapup: (key: string) =>
    post<{ ok: boolean; task_timeout_wrapup_default: string; task_timeout_wrapup_max_turns_default: number }>(
      `/agents/${key}/wrapup/task-timeout/reset`,
      {},
    ),
  // P3 triggers (custom agents only)
  agentTriggers: (key: string) =>
    get<{ triggers: AgentTrigger[] }>(`/agents/${key}/triggers`).then((r) => arr(r.triggers)),
  createTrigger: (key: string, t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">) =>
    post<AgentTrigger>(`/agents/${key}/triggers`, t),
  updateTrigger: (id: number, t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">) =>
    patch<{ ok: boolean }>(`/triggers/${id}`, t),
  deleteTrigger: (id: number) => del<{ deleted: number }>(`/triggers/${id}`),
  saveAgentConfig: (
    key: string,
    patch: {
      llm_profile_id?: number | null; // number = bound; null = unbound (follow task/global); omitted = untouched
      max_turns?: number;
      run_seconds?: number;
      web_search?: boolean;
      interactive_shell?: boolean;
      trigger_run_mode?: "serial" | "parallel";
      trigger_merge_mode?: "by_task" | "all" | "none";
      trigger_max_parallel?: number;
    },
  ) => put<{ ok: boolean }>(`/agents/${key}/config`, patch),
  agentPromptVersions: (key: string) =>
    get<{ versions: PromptVersion[] }>(`/agents/${key}/prompts`).then((r) => arr(r.versions)),
  agentVariables: (key: string) =>
    get<{ variables: PromptVar[] }>(`/agents/${key}/variables`).then((r) => arr(r.variables)),
  previewAgentPrompt: (key: string, template: string, sample?: Record<string, string>) =>
    post<{ rendered: string; error?: string }>(`/agents/${key}/prompt/preview`, { template, sample }),
  getAgentVisibility: (key: string) => get<{ mcp: number[]; skill: string[] }>(`/agents/${key}/visibility`),
  setAgentVisibility: (key: string, mcp: number[], skill: string[]) =>
    put<{ ok: boolean }>(`/agents/${key}/visibility`, { mcp, skill }),

  // ---- tools (built-in tool catalog) ----
  tools: () => get<{ tools: Tool[] }>("/tools").then((r) => arr(r.tools)),
  saveTool: (key: string, patch: Pick<Tool, "description" | "schema" | "agents" | "enabled">) =>
    put<{ ok: boolean }>(`/tools/${key}`, patch),
  resetTool: (key: string) => post<{ ok: boolean }>(`/tools/${key}/reset`, {}),
  // custom tools
  createCustomTool: (
    t: Pick<Tool, "key" | "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">,
  ) => post<{ key: string }>("/tools/custom", t),
  updateCustomTool: (
    key: string,
    t: Pick<Tool, "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">,
  ) => put<{ ok: boolean }>(`/tools/custom/${key}`, t),
  deleteCustomTool: (key: string) => del<{ deleted: string }>(`/tools/custom/${key}`),
  testCustomTool: (body: {
    key?: string;
    kind: string;
    exec: Record<string, unknown>;
    params: Record<string, unknown>;
  }) => post<{ output: string; is_error: boolean }>("/tools/custom/test", body),
  detectPython: () => post<{ python_interpreter: string }>("/settings/python/detect", {}),

  // ---- mcp ----
  mcpServers: () => get<{ servers: MCPServer[] }>("/mcp").then((r) => arr(r.servers)),
  saveMcpServer: (m: Partial<MCPServer>) => post<{ id: number }>("/mcp", m),
  deleteMcpServer: (id: number) => del<{ deleted: number }>(`/mcp/${id}`),
  mcpTools: (id: number) => get<{ tools: MCPTool[] }>(`/mcp/${id}/tools`).then((r) => arr(r.tools)),
  refreshMcpServer: (id: number) => post<{ tools: MCPTool[] }>(`/mcp/${id}/refresh`, {}).then((r) => arr(r.tools)),

  // ---- asset sync (ScopeSentry data source) ----
  ssStatus: () =>
    get<{ exists: boolean; configured: boolean; enabled: boolean; reachable: boolean; url?: string; tools: string[] }>(
      "/sync/scopesentry/status",
    ),
  ssDatasource: (body: { url?: string; api_key?: string }) =>
    post<{ id: number; enabled: boolean }>("/sync/scopesentry/datasource", body),
  ssProjects: (page = 1, size = 50, search = "") =>
    get<{ projects: SSProject[]; tag: Record<string, number> }>(
      `/sync/scopesentry/projects?page=${page}&size=${size}${search ? `&search=${encodeURIComponent(search)}` : ""}`,
    ).then((r) => ({ projects: arr(r.projects), tag: r.tag ?? {} })),
  ssTasks: (page = 1, size = 50, search = "") =>
    get<{ tasks: SSTask[] }>(
      `/sync/scopesentry/tasks?page=${page}&size=${size}${search ? `&search=${encodeURIComponent(search)}` : ""}`,
    ).then((r) => arr(r.tasks)),
  ssSync: (body: {
    dimension: "project" | "task";
    targets: string[];
    asset_types: string[];
    create_company?: boolean;
    page_size?: number;
  }) =>
    post<{
      synced: Record<string, number>;
      companies: string[] | null;
      warnings: string[] | null;
      errors: string[] | null;
    }>("/sync/scopesentry/sync", body),

  // ---- skills (file system) ----
  skills: () => get<{ skills: SkillItem[] }>("/skills").then((r) => arr(r.skills)),
  createSkill: (s: {
    name: string;
    description: string;
    license?: string;
    compatibility?: string;
    mcps?: string[];
    instructions?: string;
  }) => post<{ name: string }>("/skills", s),
  // uploadSkill installs a skill from a .zip (multipart). Surfaces the backend
  // error text (e.g. already exists / missing SKILL.md) so the UI can show a precise message.
  uploadSkill: async (file: File, overwrite = false): Promise<{ name: string; files: number }> => {
    if (MOCK) return { name: file.name.replace(/\.zip$/i, ""), files: 1 };
    const fd = new FormData();
    fd.append("file", file);
    const token = getToken();
    const r = await fetch(`/api/skills/upload${overwrite ? "?overwrite=true" : ""}`, {
      method: "POST",
      body: fd,
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body?.error || t("Upload failed ({status})", { status: r.status }));
    return body;
  },
  deleteSkill: (name: string) => del<{ deleted: string }>(`/skills/${name}`),
  updateSkillMeta: (
    name: string,
    meta: { mcps?: string[]; description?: string; license?: string; compatibility?: string },
  ) => put<{ ok: boolean }>(`/skills/${name}/meta`, meta),
  createSkillDir: (skill: string, path: string) => post<{ dir: string }>(`/skills/${skill}/dirs`, { path }),
  skillFiles: (name: string) => get<{ files: string[] }>(`/skills/${name}/files`).then((r) => r.files),
  readSkillFile: (name: string, file: string) =>
    get<{ content: string; file: string }>(`/skills/${name}/files/${file}`).then((r) => r.content),
  writeSkillFile: (name: string, file: string, content: string) =>
    put<{ ok: boolean }>(`/skills/${name}/files/${file}`, { content }),
  deleteSkillPath: (skill: string, path: string) => del<{ deleted: string }>(`/skills/${skill}/files/${path}`),
  skillUsage: (name: string, limit = 50) =>
    get<{ calls: SkillCall[] }>(`/skills/${name}/usage?limit=${limit}`).then((r) => arr(r.calls)),
  missingSkills: (limit = 20) =>
    get<{ missing: MissingSkill[] }>(`/skills/missing?limit=${limit}`).then((r) => arr(r.missing)),

  // ---- visibility (MCP resource side) ---- (agent ids are strings per spec)
  resourceVisibility: (kind: string, id: number) =>
    get<{ agents: string[] }>(`/visibility/${kind}/${id}`).then((r) => arr(r.agents)),
  toggleVisibility: (agentId: string, kind: string, resourceId: number, visible: boolean) =>
    post<{ ok: boolean }>("/visibility/toggle", { agent_id: agentId, kind, resource_id: resourceId, visible }),

  // ---- visibility (Skill, by name) ----
  skillVisibility: (name: string) => get<{ agents: string[] }>(`/visibility/skill/${name}`).then((r) => arr(r.agents)),
  toggleSkillVisibility: (agentId: string, skillName: string, visible: boolean) =>
    post<{ ok: boolean }>("/visibility/skill/toggle", { agent_id: agentId, skill_name: skillName, visible }),

  // ---- intercept rules ----
  interceptRules: () => get<{ rules: InterceptRule[] }>("/intercept/rules").then((r) => arr(r.rules)),
  createInterceptRule: (rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    post<InterceptRule>("/intercept/rules", rule),
  updateInterceptRule: (id: number, rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    put<InterceptRule>(`/intercept/rules/${id}`, rule),
  deleteInterceptRule: (id: number) => del<{ deleted: number }>(`/intercept/rules/${id}`),
  toggleInterceptRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/intercept/rules/${id}/toggle`, { enabled }),

  // ---- asset intercept rules (asset interception: global blocklist) ----
  assetInterceptRules: () => get<{ rules: AssetInterceptRule[] }>("/asset-intercept/rules").then((r) => arr(r.rules)),
  createAssetInterceptRule: (rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">) =>
    post<AssetInterceptRule>("/asset-intercept/rules", rule),
  updateAssetInterceptRule: (id: number, rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">) =>
    put<AssetInterceptRule>(`/asset-intercept/rules/${id}`, rule),
  deleteAssetInterceptRule: (id: number) => del<{ deleted: number }>(`/asset-intercept/rules/${id}`),
  toggleAssetInterceptRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/asset-intercept/rules/${id}/toggle`, { enabled }),

  // ---- intercept pending (ask) ----
  interceptPending: () => get<{ pending: InterceptPending[] }>("/intercept/pending").then((r) => arr(r.pending)),
  interceptGetOne: (id: number) => get<InterceptPending>(`/intercept/pending/${id}`),
  interceptDecide: (id: number, decision: "allowed" | "denied") =>
    post<{ ok: boolean }>(`/intercept/pending/${id}/decide`, { decision }),
  // 200 even on partial failure: each id carries its own ok/error.
  interceptBatchDecide: (ids: number[], decision: "allowed" | "denied") =>
    post<import("@/lib/types").InterceptBatchDecideResult>("/intercept/pending/batch-decide", { ids, decision }),
  // No body: the server derives the rule from the stored request, which stays pending.
  interceptAlwaysAllow: (id: number) =>
    post<{ rule: InterceptRule; created: boolean }>(`/intercept/pending/${id}/always-allow`),
  interceptExecution: (id: number, conversationId?: number) =>
    get<import("@/lib/types").InterceptExecution>(
      `/intercept/history/${id}/execution${conversationId ? `?conversation=${conversationId}` : ""}`,
    ),
  interceptDetail: (id: number) => get<InterceptDetail>(`/intercept/history/${id}`),
  interceptHistory: () => get<{ items: InterceptApprovalRow[] }>("/intercept/history").then((r) => arr(r.items)),
  interceptHistoryPage: (page = 1, size = 20, filter: InterceptApprovalFilter = {}) =>
    get<{ items: InterceptApprovalRow[]; total?: number }>(
      `/intercept/history?${interceptPageQuery(page, size, filter)}`,
    ).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
    })),
  interceptTask: (taskId: string) =>
    get<{ items: InterceptApprovalRow[] }>(`/intercept/task/${taskId}`).then((r) => arr(r.items)),
  interceptTaskPage: (taskId: string, page = 1, size = 20, filter: InterceptApprovalFilter = {}) =>
    get<{ items: InterceptApprovalRow[]; total?: number }>(
      `/intercept/task/${encodeURIComponent(taskId)}?${interceptPageQuery(page, size, filter)}`,
    ).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
    })),

  // ---- intercept tool-config (global tool interception scope) ----
  interceptGetToolConfig: async (): Promise<{ enabled_tools: string[] }> => {
    if (MOCK) return { enabled_tools: ["bash"] };
    const token = getToken();
    const r = await fetch("/api/intercept/tool-config", {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(await r.text());
    return r.json();
  },
  interceptSetToolConfig: async (enabledTools: string[]): Promise<void> => {
    if (MOCK) return;
    const token = getToken();
    const r = await fetch("/api/intercept/tool-config", {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({ enabled_tools: enabledTools }),
    });
    if (!r.ok) throw new Error(await r.text());
  },

  // ---- intercept LLM judge (model fallback approval, global config) ----
  interceptGetJudgeConfig: () => get<JudgeConfig>("/intercept/judge"),
  interceptSetJudgeConfig: (cfg: JudgeConfig) => put<{ ok: boolean }>("/intercept/judge", cfg),
  interceptJudgeUsage: (days = 30) => get<JudgeUsage>(`/intercept/judge/usage?days=${days}`),

  // ---- commands (tool execution history, any tool) ----
  commands: (params?: { task?: string; q?: string; page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    sp.set("page", String(params?.page ?? 0));
    sp.set("size", String(params?.size ?? 50));
    return get<{ commands: CommandRecord[]; total: number }>(`/commands?${sp}`);
  },
  // Per-tool call counts; reuses the list's task/q filters and stats the whole result set, not the current page.
  commandStats: (params?: { task?: string; q?: string }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    return get<{ stats: ToolStat[] }>(`/commands/stats?${sp}`);
  },

  // ---- LLM records ----
  llmRecords: (params?: { model?: string; session?: string; task?: string; page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.model) sp.set("model", params.model);
    if (params?.session) sp.set("session", params.session);
    if (params?.task) sp.set("task", params.task);
    if (params?.page !== undefined) sp.set("page", String(params.page));
    sp.set("size", String(params?.size ?? 50));
    return get<{ records: LLMRecordItem[]; total: number }>(`/llm/records?${sp}`);
  },
  llmRecordDetail: (id: number) => get<LLMRecordDetail>(`/llm/records/${id}`),
  llmTasks: () => get<{ tasks: LLMTask[] }>(`/llm/records/tasks`),
  llmRecordsDeleteTask: (task: string) => del<{ deleted: number }>(`/llm/records?task=${encodeURIComponent(task)}`),
  // Token usage of this task aggregated per model (from the always-on llm_usage metering
  // ledger, exact per call, covering per-agent bindings / pooling / interrupted spend).
  tokensByModel: (task: string) =>
    get<{ models: ModelTokenStat[] }>(`/llm/records/by-model?task=${encodeURIComponent(task)}`),

  // ---- QUARTEX (Quantum AI) ----
  qaiVendors: () => get<{ vendors: QAIVendor[]; tools: QAIToolMeta[] }>("/qai/vendors"),
  qaiProviders: () => get<{ providers: QAIProvider[] }>("/qai/providers"),
  qaiSaveProvider: (
    p: Partial<QAIProvider> & { api_key?: string; clear_api_key?: boolean; timeout_seconds?: number },
  ) => post<{ id: number }>("/qai/providers", p),
  qaiDeleteProvider: (id: number) => del<{ deleted: number }>(`/qai/providers/${id}`),
  qaiActivateProvider: (id: number) => post<{ ok: boolean }>("/qai/providers/active", { id }),
  qaiTestProvider: (id: number) =>
    post<{ ok: boolean; vendor?: string; base_url?: string; error?: string }>(`/qai/providers/${id}/test`),
  qaiStatus: () => get<QAIStatus>("/qai/status"),
  qaiJobs: (limit = 50) => get<{ jobs: QAIJob[] }>(`/qai/jobs?limit=${limit}`),
  qaiJob: (id: number) => get<QAIJob>(`/qai/jobs/${id}`),
  qaiCancelJob: (id: number) => post<{ ok: boolean }>(`/qai/jobs/${id}/cancel`),
  qaiRun: (body: {
    kind: string;
    vendor?: string;
    program?: string;
    prompt?: string;
    system?: string;
    backend?: string;
    shots?: number;
    params?: Record<string, unknown>;
  }) => post<{ job: QAIJob; result?: QAIJob["result"]; hex?: string; bytes?: number }>("/qai/run", body),
  qaiPQC: (text: string, checklist = false) =>
    post<{ pqc: QAIPQCSummary; checklist?: string[] }>("/qai/pqc", {
      text,
      checklist,
    }),
  qaiPQCRules: () => get<{ checklist: string[] }>("/qai/pqc/rules"),

  // ---- QUARTEX-QRT ----
  qrtGraphs: (task?: string) => get<{ graphs: QRTGraphSummary[] }>(`/qrt/graphs${tq(task)}`),
  qrtBuild: (body: { task_id: number; scope_asset_ids?: number[]; observations: QRTObservation[]; mirror?: boolean }) =>
    post<{ graph: QRTGraph }>("/qrt/build", body),
  qrtOptimize: (body: {
    task_id: number;
    graph_id: number;
    mode?: "qubo" | "qaoa";
    vendor?: string;
    backend?: string;
    shots?: number;
    budget?: number;
    max_candidates?: number;
  }) => post<{ run: QRTRun }>("/qrt/optimize", body),
  qrtRuns: (task?: string) => get<{ runs: QRTRunSummary[] }>(`/qrt/runs${tq(task)}`),
  qrtRun: (id: number, task?: string) => get<{ run: QRTRun }>(`/qrt/runs/${id}${tq(task)}`),
  qrtReport: async (id: number, task?: string) => {
    const token = getToken();
    const r = await fetch(`/api/qrt/runs/${id}/report${tq(task)}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(t("QRT report failed: {error}", { error: r.status }));
    return r.text();
  },
  qrtIntent: (body: {
    task_id: number;
    run_id: number;
    candidate_key: string;
    asset_ids?: number[];
    parent_ids?: number[];
    priority?: number;
    confirm: boolean;
  }) => post<{ intent_id: number; summary: string; priority: number }>("/qrt/intent", body),

  // ---- QUARTEX-QDT ----
  qdtRuns: (task?: string) => get<{ qdt_runs: QDTSummary[] }>(`/qrt/halflife${tq(task)}`),
  qdtCompute: (body: QDTInput & { task_id: number; graph_id: number; qrt_run_id?: number }) =>
    post<{ qdt_run: QDTRun }>("/qrt/halflife", body),
  qdtRun: (id: number, task?: string) => get<{ qdt_run: QDTRun }>(`/qrt/halflife/${id}${tq(task)}`),
  qdtReport: async (id: number, task?: string) => {
    const token = getToken();
    const r = await fetch(`/api/qrt/halflife/${id}/report${tq(task)}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(t("QDT report failed: {error}", { error: r.status }));
    return r.text();
  },
  dynamicRuns: (task?: string) => get<{ dynamic_runs: DynamicSummary[] }>(`/qrt/dynamic${tq(task)}`),
  dynamicCompute: (body: {
    task_id: number;
    graph_id: number;
    qrt_run_id?: number;
    qdt_run_id?: number;
    periods?: number;
    period_label?: string;
    budget_per_period?: number;
    risk_growth?: number;
    discount?: number;
    penalty?: number;
    max_candidates?: number;
    vendor?: string;
    backend?: string;
    shots?: number;
    precedence?: Record<string, string[]>;
  }) => post<{ dynamic_run: DynamicRun }>("/qrt/dynamic", body),
  dynamicRun: (id: number, task?: string) => get<{ dynamic_run: DynamicRun }>(`/qrt/dynamic/${id}${tq(task)}`),
  dynamicReport: async (id: number, task?: string) => {
    const token = getToken();
    const r = await fetch(`/api/qrt/dynamic/${id}/report${tq(task)}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(t("Dynamic report failed: {error}", { error: r.status }));
    return r.text();
  },
  qrtCBOM: async (graphId: number, task?: string, qrtRunId?: number, qdtRunId?: number) => {
    const token = getToken();
    const params = new URLSearchParams();
    if (task) params.set("task", task);
    if (qrtRunId) params.set("run", String(qrtRunId));
    if (qdtRunId) params.set("qdt", String(qdtRunId));
    const suffix = params.size ? `?${params.toString()}` : "";
    const r = await fetch(`/api/qrt/graphs/${graphId}/cbom${suffix}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!r.ok) throw new Error(t("CBOM export failed: {error}", { error: r.status }));
    return r.text();
  },

  mitreDashboard: (task?: string) =>
    get<MitreDashboardData>(`/mitre/dashboard${task ? `?task=${encodeURIComponent(task)}` : ""}`),

  bugBountyDashboard: (task?: string) =>
    get<BugBountyDashboardData>(`/bug-bounty/dashboard${task ? `?task=${encodeURIComponent(task)}` : ""}`),

  reportModels: () => get<ReportModelsData>("/reports/models"),
  reportGenerate: (body: ReportGenerateInput) => post<ReportDocument>("/reports/generate", body),
  reportDocuments: (task?: number, limit = 50) =>
    get<ReportDocumentsData>(
      `/reports/documents${task ? `?task=${encodeURIComponent(String(task))}` : ""}${limit !== 50 ? `${task ? "&" : "?"}limit=${limit}` : ""}`,
    ),
  reportDocument: (id: number) => get<ReportDocument>(`/reports/documents/${id}`),

  attackCatalog: () =>
    get<{
      domains: Record<string, string | number>[];
      stats: Record<string, number>;
    }>("/attack/catalog"),
  attackSearch: (q: {
    text?: string;
    domain?: AttackDomain | "";
    kind?: string;
    tactic?: string;
    external_id?: string;
    limit?: number;
  }) => {
    const p = new URLSearchParams();
    if (q.text) p.set("text", q.text);
    if (q.domain) p.set("domain", q.domain);
    if (q.kind) p.set("kind", q.kind);
    if (q.tactic) p.set("tactic", q.tactic);
    if (q.external_id) p.set("external_id", q.external_id);
    if (q.limit) p.set("limit", String(q.limit));
    const suffix = p.size ? `?${p.toString()}` : "";
    return get<{ objects: AttackObject[] }>(`/attack/search${suffix}`);
  },
  attackObject: (id: string) =>
    get<{ object: AttackObject; related: AttackObject[]; relationships: Record<string, string>[] }>(
      `/attack/objects/${encodeURIComponent(id)}`,
    ),
  attackMatrix: (domain: AttackDomain) => get<AttackMatrix>(`/attack/matrix?domain=${domain}`),
  attackCapabilities: (q: { domain?: AttackDomain | ""; technique_id?: string; limit?: number }) => {
    const p = new URLSearchParams();
    if (q.domain) p.set("domain", q.domain);
    if (q.technique_id) p.set("technique_id", q.technique_id);
    if (q.limit) p.set("limit", String(q.limit));
    const suffix = p.size ? `?${p.toString()}` : "";
    return get<{ capabilities: AttackCapability[] }>(`/attack/capabilities${suffix}`);
  },
  attackMappings: (task: string, q: { entity_type?: string; entity_id?: number; technique_id?: string } = {}) => {
    const p = new URLSearchParams({ task });
    if (q.entity_type) p.set("entity_type", q.entity_type);
    if (q.entity_id) p.set("entity_id", String(q.entity_id));
    if (q.technique_id) p.set("technique_id", q.technique_id);
    return get<{ mappings: AttackMapping[] }>(`/attack/mappings?${p.toString()}`);
  },
  attackCreateMapping: (
    body: Omit<AttackMapping, "id" | "created_at" | "technique_name" | "domain"> & { confirm: true },
  ) => post<{ mapping: AttackMapping }>("/attack/mappings", body),
  attackDeleteMapping: (id: number, task: string) =>
    del<{ deleted: number }>(`/attack/mappings/${id}?task=${encodeURIComponent(task)}&confirm=true`),
  attackCoverage: (task: string) => get<AttackCoverageReport>(`/attack/coverage${tq(task)}`),
  attackNavigator: (task: string, domain: AttackDomain | "", name?: string) => {
    const p = new URLSearchParams({ task });
    if (domain) p.set("domain", domain);
    if (name) p.set("name", name);
    return get<AttackNavigatorLayer>(`/attack/navigator?${p.toString()}`);
  },

  emb3dCatalog: () =>
    get<{
      bundle_id: string;
      stats: Record<string, string | number>;
      categories: Record<string, unknown>;
    }>("/emb3d/catalog"),
  emb3dSearch: (q: {
    text?: string;
    kind?: Emb3dKind | "";
    category?: string;
    maturity?: string;
    external_id?: string;
    limit?: number;
  }) => {
    const p = new URLSearchParams();
    if (q.text) p.set("text", q.text);
    if (q.kind) p.set("kind", q.kind);
    if (q.category) p.set("category", q.category);
    if (q.maturity) p.set("maturity", q.maturity);
    if (q.external_id) p.set("external_id", q.external_id);
    if (q.limit) p.set("limit", String(q.limit));
    const suffix = p.size ? `?${p.toString()}` : "";
    return get<{ objects: Emb3dObject[] }>(`/emb3d/search${suffix}`);
  },
  emb3dObject: (id: string) =>
    get<{
      object: Emb3dObject;
      related: Emb3dObject[];
      relationships: Emb3dRelationship[];
    }>(`/emb3d/objects/${encodeURIComponent(id)}`),
  emb3dThreats: (properties: string[]) =>
    get<{ threats: Emb3dObject[] }>(`/emb3d/threats?properties=${encodeURIComponent(properties.join(","))}`),
  emb3dMitigations: (threatID: string) =>
    get<{ mitigations: Emb3dObject[] }>(`/emb3d/mitigations?threat_id=${encodeURIComponent(threatID)}`),
  emb3dAssess: (body: { properties?: string[]; profile_id?: number }) => post<Emb3dReport>("/emb3d/assess", body),
  emb3dCapabilities: (q: { category?: string; maturity?: string; limit?: number }) => {
    const p = new URLSearchParams();
    if (q.category) p.set("category", q.category);
    if (q.maturity) p.set("maturity", q.maturity);
    if (q.limit) p.set("limit", String(q.limit));
    const suffix = p.size ? `?${p.toString()}` : "";
    return get<{ capabilities: Emb3dCapability[] }>(`/emb3d/capabilities${suffix}`);
  },
  emb3dInfer: (assetID: number, task?: string) => {
    const p = new URLSearchParams({ asset_id: String(assetID) });
    if (task) p.set("task", task);
    return get<{
      asset_id: number;
      properties: Emb3dPropertyInference[];
      suggested_ids: string[];
    }>(`/emb3d/infer?${p.toString()}`);
  },
  emb3dProfiles: (task: string, assetID?: number) => {
    const p = new URLSearchParams({ task });
    if (assetID) p.set("asset_id", String(assetID));
    return get<{ profiles: Emb3dProfile[] }>(`/emb3d/profiles?${p.toString()}`);
  },
  emb3dSaveProfile: (body: Omit<Emb3dProfile, "id" | "created_at"> & { confirm: true }) =>
    post<{ profile: Emb3dProfile }>("/emb3d/profiles", body),
  emb3dDeleteProfile: (id: number, task: string) =>
    del<{ deleted: number }>(`/emb3d/profiles/${id}?task=${encodeURIComponent(task)}&confirm=true`),
  emb3dMappings: (task: string, q: { entity_type?: string; entity_id?: number; object_id?: string } = {}) => {
    const p = new URLSearchParams({ task });
    if (q.entity_type) p.set("entity_type", q.entity_type);
    if (q.entity_id) p.set("entity_id", String(q.entity_id));
    if (q.object_id) p.set("object_id", q.object_id);
    return get<{ mappings: Emb3dMapping[] }>(`/emb3d/mappings?${p.toString()}`);
  },
  emb3dCreateMapping: (
    body: Omit<Emb3dMapping, "id" | "created_at" | "object_name" | "object_kind"> & { confirm: true },
  ) => post<{ mapping: Emb3dMapping }>("/emb3d/mappings", body),
  emb3dDeleteMapping: (id: number, task: string) =>
    del<{ deleted: number }>(`/emb3d/mappings/${id}?task=${encodeURIComponent(task)}&confirm=true`),
  emb3dCoverage: (task: string, kind?: Emb3dKind | "") => {
    const p = new URLSearchParams({ task });
    if (kind) p.set("kind", kind);
    return get<{ rows: Emb3dCoverageRow[]; total: number }>(`/emb3d/coverage?${p.toString()}`);
  },

  d3fendCatalog: () =>
    get<{
      version: string;
      source_url: string;
      stats: Record<string, unknown>;
    }>("/d3fend/catalog"),
  d3fendSearch: (q: {
    text?: string;
    kind?: D3fendKind | "";
    tactic?: string;
    external_id?: string;
    limit?: number;
  }) => {
    const p = new URLSearchParams();
    if (q.text) p.set("text", q.text);
    if (q.kind) p.set("kind", q.kind);
    if (q.tactic) p.set("tactic", q.tactic);
    if (q.external_id) p.set("external_id", q.external_id);
    if (q.limit) p.set("limit", String(q.limit));
    const suffix = p.size ? `?${p.toString()}` : "";
    return get<{ objects: D3fendObject[] }>(`/d3fend/search${suffix}`);
  },
  d3fendObject: (id: string) =>
    get<{
      object: D3fendObject;
      related: D3fendObject[];
      relationships: D3fendRelation[];
    }>(`/d3fend/objects/${encodeURIComponent(id)}`),
  d3fendRelated: (id: string, predicate?: string) => {
    const p = new URLSearchParams({ id });
    if (predicate) p.set("predicate", predicate);
    return get<{ relationships: D3fendRelation[] }>(`/d3fend/related?${p.toString()}`);
  },
  d3fendDescendants: (id: string) =>
    get<{ descendants: D3fendObject[] }>(`/d3fend/descendants?id=${encodeURIComponent(id)}`),
  d3fendTactics: () => get<{ tactics: D3fendObject[] }>("/d3fend/tactics"),
  d3fendCountermeasures: (attackID: string, limit = 25) => {
    const p = new URLSearchParams({ attack_id: attackID, limit: String(limit) });
    return get<{ countermeasures: D3fendCountermeasure[] }>(`/d3fend/countermeasures?${p.toString()}`);
  },
  d3fendAssess: (body: {
    attack_id?: string;
    tactic?: string;
    artifact?: string;
    text?: string;
    objects?: string[];
    limit?: number;
    profile_id?: number;
  }) => post<D3fendAssessment>("/d3fend/assess", body),
  d3fendCapabilities: (q: { kind?: D3fendKind | ""; limit?: number }) => {
    const p = new URLSearchParams();
    if (q.kind) p.set("kind", q.kind);
    if (q.limit) p.set("limit", String(q.limit));
    const suffix = p.size ? `?${p.toString()}` : "";
    return get<{ capabilities: D3fendCapability[] }>(`/d3fend/capabilities${suffix}`);
  },
  d3fendProfiles: (task: string, assetID?: number) => {
    const p = new URLSearchParams({ task });
    if (assetID) p.set("asset_id", String(assetID));
    return get<{ profiles: D3fendProfile[] }>(`/d3fend/profiles?${p.toString()}`);
  },
  d3fendSaveProfile: (body: Omit<D3fendProfile, "id" | "created_at"> & { confirm: true }) =>
    post<{ profile: D3fendProfile }>("/d3fend/profiles", body),
  d3fendDeleteProfile: (id: number, task: string) =>
    del<{ deleted: number }>(`/d3fend/profiles/${id}?task=${encodeURIComponent(task)}&confirm=true`),
  d3fendMappings: (task: string, q: { entity_type?: string; entity_id?: number; object_id?: string } = {}) => {
    const p = new URLSearchParams({ task });
    if (q.entity_type) p.set("entity_type", q.entity_type);
    if (q.entity_id) p.set("entity_id", String(q.entity_id));
    if (q.object_id) p.set("object_id", q.object_id);
    return get<{ mappings: D3fendMapping[] }>(`/d3fend/mappings?${p.toString()}`);
  },
  d3fendCreateMapping: (
    body: Omit<D3fendMapping, "id" | "created_at" | "object_name" | "object_kind"> & { confirm: true },
  ) => post<{ mapping: D3fendMapping }>("/d3fend/mappings", body),
  d3fendDeleteMapping: (id: number, task: string) =>
    del<{ deleted: number }>(`/d3fend/mappings/${id}?task=${encodeURIComponent(task)}&confirm=true`),
  d3fendCoverage: (task: string, kind?: D3fendKind | "") => {
    const p = new URLSearchParams({ task });
    if (kind) p.set("kind", kind);
    return get<{ rows: D3fendCoverageRow[]; total: number }>(`/d3fend/coverage?${p.toString()}`);
  },

  atlasCatalog: () =>
    get<{
      version: string;
      source_url: string;
      bundle_url: string;
      stats: Record<string, unknown>;
    }>("/atlas/catalog"),
  atlasSearch: (q: {
    text?: string;
    kind?: AtlasKind | "";
    tactic?: string;
    external_id?: string;
    attack_id?: string;
    limit?: number;
  }) => {
    const p = new URLSearchParams();
    if (q.text) p.set("text", q.text);
    if (q.kind) p.set("kind", q.kind);
    if (q.tactic) p.set("tactic", q.tactic);
    if (q.external_id) p.set("external_id", q.external_id);
    if (q.attack_id) p.set("attack_id", q.attack_id);
    if (q.limit) p.set("limit", String(q.limit));
    const suffix = p.size ? `?${p.toString()}` : "";
    return get<{ objects: AtlasObject[] }>(`/atlas/search${suffix}`);
  },
  atlasObject: (id: string) =>
    get<{
      object: AtlasObject;
      related: AtlasObject[];
      relationships: AtlasRelationship[];
    }>(`/atlas/objects/${encodeURIComponent(id)}`),
  atlasTactics: () => get<{ tactics: AtlasObject[] }>("/atlas/tactics"),
  atlasTechniques: (q: { tactic?: string; subtechniques?: boolean; limit?: number } = {}) => {
    const p = new URLSearchParams();
    if (q.tactic) p.set("tactic", q.tactic);
    if (q.subtechniques === false) p.set("subtechniques", "false");
    if (q.limit) p.set("limit", String(q.limit));
    const suffix = p.size ? `?${p.toString()}` : "";
    return get<{ techniques: AtlasObject[] }>(`/atlas/techniques${suffix}`);
  },
  atlasMitigations: (limit = 200) => get<{ mitigations: AtlasObject[] }>(`/atlas/mitigations?limit=${limit}`),
  atlasCaseStudies: (limit = 200) => get<{ case_studies: AtlasObject[] }>(`/atlas/case-studies?limit=${limit}`),
  atlasCapabilities: (q: { technique_id?: string; limit?: number } = {}) => {
    const p = new URLSearchParams();
    if (q.technique_id) p.set("technique_id", q.technique_id);
    if (q.limit) p.set("limit", String(q.limit));
    const suffix = p.size ? `?${p.toString()}` : "";
    return get<{ capabilities: AtlasCapability[] }>(`/atlas/capabilities${suffix}`);
  },
  atlasProfiles: (task: string, assetID?: number) => {
    const p = new URLSearchParams({ task });
    if (assetID) p.set("asset_id", String(assetID));
    return get<{ profiles: AtlasProfile[] }>(`/atlas/profiles?${p.toString()}`);
  },
  atlasSaveProfile: (body: Omit<AtlasProfile, "id" | "created_at"> & { confirm: true }) =>
    post<{ profile: AtlasProfile }>("/atlas/profiles", body),
  atlasDeleteProfile: (id: number, task: string) =>
    del<{ deleted: number }>(`/atlas/profiles/${id}?task=${encodeURIComponent(task)}&confirm=true`),
  atlasMappings: (task: string, q: { entity_type?: string; entity_id?: number; technique_id?: string } = {}) => {
    const p = new URLSearchParams({ task });
    if (q.entity_type) p.set("entity_type", q.entity_type);
    if (q.entity_id) p.set("entity_id", String(q.entity_id));
    if (q.technique_id) p.set("technique_id", q.technique_id);
    return get<{ mappings: AtlasMapping[] }>(`/atlas/mappings?${p.toString()}`);
  },
  atlasCreateMapping: (
    body: Omit<AtlasMapping, "id" | "created_at" | "technique_name" | "tactic_ids"> & { confirm: true },
  ) => post<{ mapping: AtlasMapping }>("/atlas/mappings", body),
  atlasDeleteMapping: (id: number, task: string) =>
    del<{ deleted: number }>(`/atlas/mappings/${id}?task=${encodeURIComponent(task)}&confirm=true`),
  atlasCoverage: (task: string) => get<AtlasCoverageReportShape>(`/atlas/coverage?${new URLSearchParams({ task })}`),
  atlasNavigator: (task: string, name?: string) => {
    const p = new URLSearchParams({ task });
    if (name) p.set("name", name);
    return get<AtlasNavigatorLayer>(`/atlas/navigator?${p.toString()}`);
  },

  fightCatalog: () =>
    get<{
      version: string;
      source_url: string;
      catalog_url: string;
      stats: Record<string, unknown>;
    }>("/fight/catalog"),
  fightSearch: (q: {
    text?: string;
    kind?: FightKind | "";
    tactic?: string;
    external_id?: string;
    attack_id?: string;
    limit?: number;
  }) => {
    const p = new URLSearchParams();
    if (q.text) p.set("text", q.text);
    if (q.kind) p.set("kind", q.kind);
    if (q.tactic) p.set("tactic", q.tactic);
    if (q.external_id) p.set("external_id", q.external_id);
    if (q.attack_id) p.set("attack_id", q.attack_id);
    if (q.limit) p.set("limit", String(q.limit));
    const suffix = p.size ? `?${p.toString()}` : "";
    return get<{ objects: FightObject[] }>(`/fight/search${suffix}`);
  },
  fightObject: (id: string) =>
    get<{
      object: FightObject;
      related: FightObject[];
      relationships: FightRelationship[];
    }>(`/fight/objects/${encodeURIComponent(id)}`),
  fightTactics: () => get<{ tactics: FightObject[] }>("/fight/tactics"),
  fightTechniques: (q: { tactic?: string; subtechniques?: boolean; limit?: number } = {}) => {
    const p = new URLSearchParams();
    if (q.tactic) p.set("tactic", q.tactic);
    if (q.subtechniques === false) p.set("subtechniques", "false");
    if (q.limit) p.set("limit", String(q.limit));
    const suffix = p.size ? `?${p.toString()}` : "";
    return get<{ techniques: FightObject[] }>(`/fight/techniques${suffix}`);
  },
  fightMitigations: (limit = 200) => get<{ mitigations: FightObject[] }>(`/fight/mitigations?limit=${limit}`),
  fightDataSources: (limit = 200) => get<{ data_sources: FightObject[] }>(`/fight/data-sources?limit=${limit}`),
  fightGroups: (limit = 200) => get<{ groups: FightObject[] }>(`/fight/groups?limit=${limit}`),
  fightCampaigns: (limit = 200) => get<{ campaigns: FightObject[] }>(`/fight/campaigns?limit=${limit}`),
  fightCapabilities: (q: { technique_id?: string; limit?: number } = {}) => {
    const p = new URLSearchParams();
    if (q.technique_id) p.set("technique_id", q.technique_id);
    if (q.limit) p.set("limit", String(q.limit));
    const suffix = p.size ? `?${p.toString()}` : "";
    return get<{ capabilities: FightCapability[] }>(`/fight/capabilities${suffix}`);
  },
  fightProfiles: (task: string, assetID?: number) => {
    const p = new URLSearchParams({ task });
    if (assetID) p.set("asset_id", String(assetID));
    return get<{ profiles: FightProfile[] }>(`/fight/profiles?${p.toString()}`);
  },
  fightSaveProfile: (body: Omit<FightProfile, "id" | "created_at"> & { confirm: true }) =>
    post<{ profile: FightProfile }>("/fight/profiles", body),
  fightDeleteProfile: (id: number, task: string) =>
    del<{ deleted: number }>(`/fight/profiles/${id}?task=${encodeURIComponent(task)}&confirm=true`),
  fightMappings: (task: string, q: { entity_type?: string; entity_id?: number; technique_id?: string } = {}) => {
    const p = new URLSearchParams({ task });
    if (q.entity_type) p.set("entity_type", q.entity_type);
    if (q.entity_id) p.set("entity_id", String(q.entity_id));
    if (q.technique_id) p.set("technique_id", q.technique_id);
    return get<{ mappings: FightMapping[] }>(`/fight/mappings?${p.toString()}`);
  },
  fightCreateMapping: (
    body: Omit<FightMapping, "id" | "created_at" | "technique_name" | "tactic_ids"> & { confirm: true },
  ) => post<{ mapping: FightMapping }>("/fight/mappings", body),
  fightDeleteMapping: (id: number, task: string) =>
    del<{ deleted: number }>(`/fight/mappings/${id}?task=${encodeURIComponent(task)}&confirm=true`),
  fightCoverage: (task: string) => get<FightCoverageReportShape>(`/fight/coverage?${new URLSearchParams({ task })}`),
  fightNavigator: (task: string, name?: string) => {
    const p = new URLSearchParams({ task });
    if (name) p.set("name", name);
    return get<FightNavigatorLayer>(`/fight/navigator?${p.toString()}`);
  },

  engageCatalog: () =>
    get<{
      version: string;
      source_url: string;
      homepage_url: string;
      repository_url: string;
      last_updated: string;
      stats: Record<string, unknown>;
    }>("/engage/catalog"),
  engageSearch: (q: {
    text?: string;
    kind?: EngageKind | "";
    goal?: string;
    approach?: string;
    attack_id?: string;
    eav_id?: string;
    limit?: number;
  }) => {
    const p = new URLSearchParams();
    if (q.text) p.set("text", q.text);
    if (q.kind) p.set("kind", q.kind);
    if (q.goal) p.set("goal", q.goal);
    if (q.approach) p.set("approach", q.approach);
    if (q.attack_id) p.set("attack_id", q.attack_id);
    if (q.eav_id) p.set("eav_id", q.eav_id);
    if (q.limit) p.set("limit", String(q.limit));
    const suffix = p.size ? `?${p.toString()}` : "";
    return get<{ objects: EngageObject[] }>(`/engage/search${suffix}`);
  },
  engageObject: (id: string) =>
    get<{
      object: EngageObject;
      related: EngageObject[];
      relationships: EngageRelationship[];
    }>(`/engage/objects/${encodeURIComponent(id)}`),
  engageByKind: (kind: "goals" | "approaches" | "activities" | "vulnerabilities" | "references", limit = 200) =>
    get<Record<string, EngageObject[]>>(`/engage/${kind}?limit=${limit}`),
  engageAttackMappings: (
    q: { id?: string; attack_id?: string; eav_id?: string; activity_id?: string; limit?: number } = {},
  ) => {
    const p = new URLSearchParams();
    if (q.id) p.set("id", q.id);
    if (q.attack_id) p.set("attack_id", q.attack_id);
    if (q.eav_id) p.set("eav_id", q.eav_id);
    if (q.activity_id) p.set("activity_id", q.activity_id);
    if (q.limit) p.set("limit", String(q.limit));
    const suffix = p.size ? `?${p.toString()}` : "";
    return get<{ mappings: EngageAttackMapping[] }>(`/engage/attack-mappings${suffix}`);
  },
  engageMatrix: () => get<Record<string, unknown>>("/engage/matrix"),
  engageCapabilities: (q: { activity_id?: string; limit?: number } = {}) => {
    const p = new URLSearchParams();
    if (q.activity_id) p.set("activity_id", q.activity_id);
    if (q.limit) p.set("limit", String(q.limit));
    const suffix = p.size ? `?${p.toString()}` : "";
    return get<{ capabilities: EngageCapability[] }>(`/engage/capabilities${suffix}`);
  },
  engageProfiles: (task: string, assetID?: number) => {
    const p = new URLSearchParams({ task });
    if (assetID) p.set("asset_id", String(assetID));
    return get<{ profiles: EngageProfile[] }>(`/engage/profiles?${p.toString()}`);
  },
  engageSaveProfile: (body: Omit<EngageProfile, "id" | "created_at"> & { confirm: true }) =>
    post<{ profile: EngageProfile }>("/engage/profiles", body),
  engageDeleteProfile: (id: number, task: string) =>
    del<{ deleted: number }>(`/engage/profiles/${id}?task=${encodeURIComponent(task)}&confirm=true`),
  engageMappings: (task: string, q: { entity_type?: string; entity_id?: number; activity_id?: string } = {}) => {
    const p = new URLSearchParams({ task });
    if (q.entity_type) p.set("entity_type", q.entity_type);
    if (q.entity_id) p.set("entity_id", String(q.entity_id));
    if (q.activity_id) p.set("activity_id", q.activity_id);
    return get<{ mappings: EngageMapping[] }>(`/engage/mappings?${p.toString()}`);
  },
  engageCreateMapping: (
    body: Omit<EngageMapping, "id" | "created_at" | "activity_name" | "goal_ids" | "approach_ids"> & { confirm: true },
  ) => post<{ mapping: EngageMapping }>("/engage/mappings", body),
  engageDeleteMapping: (id: number, task: string) =>
    del<{ deleted: number }>(`/engage/mappings/${id}?task=${encodeURIComponent(task)}&confirm=true`),
  engageCoverage: (task: string) => get<EngageCoverageReportShape>(`/engage/coverage?${new URLSearchParams({ task })}`),
  engageLayer: (task: string, name?: string) => {
    const p = new URLSearchParams({ task });
    if (name) p.set("name", name);
    return get<EngageLayer>(`/engage/layer?${p.toString()}`);
  },

  capecCatalog: () =>
    get<{
      version: string;
      source_url: string;
      catalog_url: string;
      source_sha256: string;
      stats: Record<string, unknown>;
    }>("/capec/catalog"),
  capecSearch: (q: {
    text?: string;
    kind?: CapecKind | "";
    status?: string;
    abstraction?: string;
    weakness?: string;
    attack_id?: string;
    external_id?: string;
    limit?: number;
  }) => {
    const p = new URLSearchParams();
    for (const [key, value] of Object.entries(q)) {
      if (value !== undefined && value !== "") p.set(key, String(value));
    }
    const suffix = p.size ? `?${p.toString()}` : "";
    return get<{ objects: CapecObject[] }>(`/capec/search${suffix}`);
  },
  capecObject: (id: string, kind?: string) => {
    const p = new URLSearchParams();
    if (kind) p.set("kind", kind);
    const suffix = p.size ? `?${p.toString()}` : "";
    return get<{ object: CapecObject; relationships: CapecRelationship[] }>(
      `/capec/objects/${encodeURIComponent(id)}${suffix}`,
    );
  },
  capecByKind: (kind: "patterns" | "categories" | "views", limit = 200) =>
    get<Record<string, CapecObject[]>>(`/capec/${kind}?limit=${limit}`),
  capecRelated: (q: { id: string; kind?: string }) => {
    const p = new URLSearchParams({ id: q.id });
    if (q.kind) p.set("kind", q.kind);
    return get<{ relationships: CapecRelationship[] }>(`/capec/related?${p.toString()}`);
  },
  capecCapabilities: (q: { pattern_id?: string; limit?: number } = {}) => {
    const p = new URLSearchParams();
    if (q.pattern_id) p.set("pattern_id", q.pattern_id);
    if (q.limit) p.set("limit", String(q.limit));
    const suffix = p.size ? `?${p.toString()}` : "";
    return get<{ capabilities: CapecCapability[] }>(`/capec/capabilities${suffix}`);
  },
  capecMappings: (task: string, q: { entity_type?: string; entity_id?: number; pattern_id?: string } = {}) => {
    const p = new URLSearchParams({ task });
    if (q.entity_type) p.set("entity_type", q.entity_type);
    if (q.entity_id) p.set("entity_id", String(q.entity_id));
    if (q.pattern_id) p.set("pattern_id", q.pattern_id);
    return get<{ mappings: CapecMapping[] }>(`/capec/mappings?${p.toString()}`);
  },
  capecCreateMapping: (
    body: Omit<CapecMapping, "id" | "created_at" | "pattern_name" | "weaknesses" | "taxonomy"> & { confirm: true },
  ) => post<{ mapping: CapecMapping }>("/capec/mappings", body),
  capecDeleteMapping: (id: number, task: string) =>
    del<{ deleted: number }>(`/capec/mappings/${id}?task=${encodeURIComponent(task)}&confirm=true`),
  capecCoverage: (task: string) => get<CapecCoverageReport>(`/capec/coverage?${new URLSearchParams({ task })}`),
};

export interface MitreDashboardBucket {
  label: string;
  count: number;
}

export interface MitreDashboardFramework {
  key: string;
  label: string;
  mappings: number;
  profiles: number;
  distinct_objects: number;
  high_confidence: number;
  confirmed: number;
  last_mapped_at: string | null;
  statuses: MitreDashboardBucket[];
  sources: MitreDashboardBucket[];
  segments: MitreDashboardBucket[];
  daily: MitreDashboardBucket[];
}

export interface MitreDashboardActivity {
  framework: string;
  object_id: string;
  object: string;
  status: string;
  source: string;
  task_id: number;
  created_at: string;
}

export interface MitreDashboardData {
  generated_at: string;
  total_mappings: number;
  total_profiles: number;
  active_frameworks: number;
  frameworks: MitreDashboardFramework[];
  recent_activity: MitreDashboardActivity[];
}

export interface BugBountyDashboardBucket {
  label: string;
  count: number;
}

export interface BugBountyDashboardModule {
  key: string;
  label: string;
  records: number;
  distinct_objects: number;
  high_confidence: number;
  confirmed: number;
  bounty_total: number;
  last_activity_at: string | null;
  statuses: BugBountyDashboardBucket[];
  severities: BugBountyDashboardBucket[];
  sources: BugBountyDashboardBucket[];
  segments: BugBountyDashboardBucket[];
  daily: BugBountyDashboardBucket[];
}

export interface BugBountyDashboardProgram {
  key: string;
  name: string;
  platform: string;
  model: string;
  status: string;
  safe_harbor: string;
  disclosure_policy: string;
  currency: string;
  min_bounty: number;
  max_bounty: number;
  source: string;
}

export interface BugBountyDashboardAsset {
  program_key: string;
  asset: string;
  asset_type: string;
  status: string;
  max_severity: string;
  source: string;
  task_id: number;
  created_at: string;
}

export interface BugBountyDashboardReward {
  code: string;
  label: string;
  category: string;
  domain_tier: string;
  information_tier: string;
  action_criticality: string;
  min_amount: number;
  max_amount: number;
  source: string;
}

export interface BugBountyDashboardActivity {
  module: string;
  object_id: string;
  object: string;
  status: string;
  source: string;
  task_id: number;
  created_at: string;
}

export interface BugBountyDashboardData {
  generated_at: string;
  total_programs: number;
  total_assets: number;
  total_reports: number;
  triaged_reports: number;
  awarded_reports: number;
  bounty_total: number;
  active_modules: number;
  modules: BugBountyDashboardModule[];
  programs: BugBountyDashboardProgram[];
  assets: BugBountyDashboardAsset[];
  rewards: BugBountyDashboardReward[];
  recent_activity: BugBountyDashboardActivity[];
}

export interface ReportModel {
  key: string;
  name: string;
  provider: string;
  source: string;
  source_url: string;
  report_type: string;
  industry: string;
  description: string;
  sections: string[];
  sample_report: string;
  enabled: boolean;
}

export interface ReportFinding {
  title: string;
  severity: string;
  description: string;
  impact: string;
  evidence: string;
  remediation: string;
  references: string[];
}

export interface ReportDocument {
  id: number;
  task_id: number;
  model_key: string;
  title: string;
  status: string;
  scope: string[];
  findings: ReportFinding[];
  metadata: Record<string, string>;
  markdown: string;
  created_at: string;
}

export interface ReportModelsData {
  models: ReportModel[];
  count: number;
}

export interface ReportDocumentsData {
  documents: ReportDocument[];
  count: number;
}

export interface ReportGenerateInput {
  model_key: string;
  title: string;
  task_id?: number;
  objectives?: string;
  scope?: string[];
  findings?: ReportFinding[];
}

interface EngageCoverageReportShape {
  rows: EngageCoverageRow[];
  summary: Record<string, unknown>;
}

interface AtlasCoverageReportShape {
  rows: AtlasCoverageRow[];
  summary: Record<string, unknown>;
}

interface FightCoverageReportShape {
  rows: FightCoverageRow[];
  summary: Record<string, unknown>;
}
