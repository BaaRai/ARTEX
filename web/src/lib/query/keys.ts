import type { FindingQuery } from "@/lib/types";

export const queryKeys = {
  agents: () => ["agents"] as const,
  mcpServers: () => ["mcpServers"] as const,
  mcpTools: (id: number) => ["mcpTools", id] as const,
  resourceVisibilityOf: (kind: string) => ["resourceVisibility", kind] as const,
  resourceVisibility: (kind: string, id: number) => ["resourceVisibility", kind, id] as const,
  activeFindingRetests: () => ["activeFindingRetests"] as const,
  findingAssetTreeAll: () => ["findingAssetTree"] as const,
  findingAssetTree: (q: Partial<FindingQuery>) => ["findingAssetTree", q] as const,
  findingGroups: (q: Partial<FindingQuery>) => ["findingGroups", q] as const,
  findingLineage: (id: string) => ["findingLineage", id] as const,
  findingRetests: (id: string) => ["findingRetests", id] as const,
  findingsPageAll: () => ["findingsPage"] as const,
  findingsPage: (q: Partial<FindingQuery>) => ["findingsPage", q] as const,
  findingStats: (company?: string) => ["findingStats", company] as const,
  findingTrafficDetail: (id: string, bindingId: string | null, contextTask?: string) =>
    ["findingTrafficDetail", id, bindingId, contextTask] as const,
  findingTraffic: (id: string, contextTask?: string) => ["findingTraffic", id, contextTask] as const,
  getFindingAll: (id: string) => ["getFinding", id] as const,
  getFinding: (id: string, contextTaskId?: string) => ["getFinding", id, contextTaskId] as const,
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
  trafficExchange: (id: string | null) => ["trafficExchange", id] as const,
};
