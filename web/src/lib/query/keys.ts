import type { FindingQuery, InterceptApprovalFilter } from "@/lib/types";

export const queryKeys = {
  agents: () => ["agents"] as const,
  settings: () => ["settings"] as const,
  tools: () => ["tools"] as const,
  mcpServers: () => ["mcpServers"] as const,
  mcpTools: (id: number) => ["mcpTools", id] as const,
  resourceVisibilityOf: (kind: string) => ["resourceVisibility", kind] as const,
  resourceVisibility: (kind: string, id: number) => ["resourceVisibility", kind, id] as const,
  notifyMeta: () => ["notifyMeta"] as const,
  notifyChannels: () => ["notifyChannels"] as const,
  notifyDeliveriesAll: () => ["notifyDeliveries"] as const,
  chatBridges: () => ["chatBridges"] as const,
  assetInterceptRules: () => ["assetInterceptRules"] as const,
  notifyDeliveries: (q: { channelId?: number; state?: string; page: number; pageSize: number }) =>
    ["notifyDeliveries", q] as const,
  skills: () => ["skills"] as const,
  missingSkills: () => ["missingSkills"] as const,
  skillVisibilityAll: () => ["skillVisibility"] as const,
  skillVisibility: (name: string) => ["skillVisibility", name] as const,
  skillUsage: (name: string, limit: number) => ["skillUsage", name, limit] as const,
  readSkillFile: (name: string, file: string) => ["readSkillFile", name, file] as const,
  llmProfiles: () => ["llmProfiles"] as const,
  llmPool: () => ["llmPool"] as const,
  interceptRules: () => ["interceptRules"] as const,
  interceptGetToolConfig: () => ["interceptGetToolConfig"] as const,
  interceptGetJudgeConfig: () => ["interceptGetJudgeConfig"] as const,
  interceptJudgeUsage: (days: number) => ["interceptJudgeUsage", days] as const,
  tasksAll: () => ["tasks"] as const,
  tasks: (companyId: number | null = null) => ["tasks", companyId] as const,
  findings: (task?: string, company?: string) => ["findings", task, company] as const,
  stats: (task?: string) => ["stats", task] as const,
  interceptPending: () => ["interceptPending"] as const,
  activity: (task?: string, opts?: { intent?: string; since?: number; limit?: number }) =>
    ["activity", task, opts] as const,
  conversationTokens: () => ["conversationTokens"] as const,
  traffic: (
    page: number,
    size: number,
    q?: {
      host: string;
      method: string;
      q: string;
      body?: string;
      path?: string;
      status?: string;
      rewritten?: string;
      respMin?: string;
      respMax?: string;
      since?: string;
      until?: string;
      sort?: string;
      order?: string;
      company?: number | null;
    },
  ) => ["traffic", page, size, q] as const,
  trafficHosts: () => ["trafficHosts"] as const,
  llmRecordsAll: () => ["llmRecords"] as const,
  llmRecords: (q: { model?: string; session?: string; task?: string; page: number; size: number }) =>
    ["llmRecords", q] as const,
  llmRecordDetailAll: () => ["llmRecordDetail"] as const,
  llmRecordDetail: (id: number) => ["llmRecordDetail", id] as const,
  llmTasks: () => ["llmTasks"] as const,
  trafficHooks: () => ["trafficHooks"] as const,
  trafficHookVersions: (id: number) => ["trafficHookVersions", id] as const,
  assetCounts: (taskId = "") => ["assetCounts", taskId] as const,
  usageStats: (days: number) => ["usageStats", days] as const,
  ssStatus: () => ["ssStatus"] as const,
  ssProjectsAll: () => ["ssProjects"] as const,
  ssProjects: (page: number, size: number, search: string, source: string) =>
    ["ssProjects", source, page, size, search] as const,
  ssTasksAll: () => ["ssTasks"] as const,
  ssTasks: (page: number, size: number, search: string, source: string) =>
    ["ssTasks", source, page, size, search] as const,
  taskTemplates: () => ["taskTemplates"] as const,
  taskCategories: () => ["taskCategories"] as const,
  taskArchives: (q: { page: number; size: number; q: string; state?: string }) => ["taskArchives", q] as const,
  companies: () => ["companies"] as const,
  conversations: () => ["conversations"] as const,
  getAgent: (key: string) => ["getAgent", key] as const,
  agentTriggers: (key: string) => ["agentTriggers", key] as const,
  task: (id: string) => ["task", id] as const,
  intents: (task?: string) => ["intents", task] as const,
  findingsPageAll: () => ["findingsPage"] as const,
  findingsPage: (q: Partial<FindingQuery>) => ["findingsPage", q] as const,
  interceptTaskPendingSummary: (taskId: string) => ["interceptTaskPendingSummary", taskId] as const,
  taskScope: (id: string) => ["taskScope", id] as const,
  taskCredentials: (id: string) => ["taskCredentials", id] as const,
  taskCoverage: (id: string) => ["taskCoverage", id] as const,
  taskCoverageFrontier: (id: string, limit = 50) => ["taskCoverageFrontier", id, limit] as const,
  taskGoals: (id: string) => ["taskGoals", id] as const,
  taskConstraints: (id: string) => ["taskConstraints", id] as const,
  taskEgress: (id: string) => ["taskEgress", id] as const,
  taskInterceptRules: (id: string) => ["taskInterceptRules", id] as const,
  tokensByModel: (task: string) => ["tokensByModel", task] as const,
  interceptHistoryPage: (page: number, size: number, filter: InterceptApprovalFilter) =>
    ["interceptHistoryPage", page, size, filter] as const,
  interceptTaskPage: (taskId: string, page: number, size: number, filter: InterceptApprovalFilter) =>
    ["interceptTaskPage", taskId, page, size, filter] as const,
  noiseStatus: () => ["noiseStatus"] as const,
  llmRetryPolicy: () => ["llmRetryPolicy"] as const,
  previewLLMPolicy: (input: string) => ["previewLLMPolicy", input] as const,
  assetsAll: () => ["assets"] as const,
  assets: (type: string, limit: number, offset: number, companyId: number | null) =>
    ["assets", type, limit, offset, companyId] as const,
  searchAssetsAll: () => ["searchAssets"] as const,
  searchAssets: (dsl: string, type: string, limit: number, offset: number, companyId: number | null) =>
    ["searchAssets", type, limit, offset, companyId, dsl] as const,
  explorationGraph: (task?: string) => ["explorationGraph", task] as const,
  taskAssets: (taskId: string, type: string, limit: number, offset: number) =>
    ["taskAssets", taskId, type, limit, offset] as const,
  searchTaskAssets: (taskId: string, dsl: string, type: string, limit: number, offset: number) =>
    ["searchTaskAssets", taskId, dsl, type, limit, offset] as const,
  tokenStats: (task?: string) => ["tokenStats", task] as const,
  chatStatus: (taskId: string) => ["chatStatus", taskId] as const,
  taskLLMResolution: (id: string) => ["taskLLMResolution", id] as const,
  taskIntentAssets: (taskId: string) => ["taskIntentAssets", taskId] as const,
  workspaceList: (path = "") => ["workspaceList", path] as const,
  interceptGetOne: (id: number) => ["interceptGetOne", id] as const,
  findingGroups: (q: Partial<FindingQuery>) => ["findingGroups", q] as const,
  findingAssetTreeAll: () => ["findingAssetTree"] as const,
  findingAssetTree: (q: Partial<FindingQuery>) => ["findingAssetTree", q] as const,
  findingStats: (company?: string) => ["findingStats", company] as const,
  activeFindingRetests: () => ["activeFindingRetests"] as const,
  findingRetests: (id: string) => ["findingRetests", id] as const,
  getFindingAll: (id: string) => ["getFinding", id] as const,
  getFinding: (id: string, contextTaskId?: string) => ["getFinding", id, contextTaskId] as const,
  findingTraffic: (id: string, contextTask?: string) => ["findingTraffic", id, contextTask] as const,
  findingTrafficDetail: (id: string, bindingId: string | null, contextTask?: string) =>
    ["findingTrafficDetail", id, bindingId, contextTask] as const,
  trafficExchange: (id: string | null) => ["trafficExchange", id] as const,
  commands: (q: { task?: string; q?: string; page: number; size: number }) => ["commands", q] as const,
  taskAssetRefs: (taskId: string, assetId: number) => ["taskAssetRefs", taskId, assetId] as const,
  taskCoverageGraph: (id: string) => ["taskCoverageGraph", id] as const,
  report: (task?: string) => ["report", task] as const,
  findingLineage: (id: string) => ["findingLineage", id] as const,
  workspaceTail: (path: string, maxBytes: number) => ["workspaceTail", path, maxBytes] as const,
  health: () => ["health"] as const,
  commandStats: (q: { task?: string; q?: string }) => ["commandStats", q] as const,
};
