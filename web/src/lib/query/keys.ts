import type { FindingQuery } from "@/lib/types";

export const queryKeys = {
  agents: () => ["agents"] as const,
  mcpServers: () => ["mcpServers"] as const,
  mcpTools: (id: number) => ["mcpTools", id] as const,
  resourceVisibilityOf: (kind: string) => ["resourceVisibility", kind] as const,
  resourceVisibility: (kind: string, id: number) => ["resourceVisibility", kind, id] as const,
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
  trafficExchange: (id: string | null) => ["trafficExchange", id] as const,
  trafficHooks: () => ["trafficHooks"] as const,
  trafficHookVersions: (id: number) => ["trafficHookVersions", id] as const,
  findingsPage: (q: Partial<FindingQuery>) => ["findingsPage", q] as const,
};
