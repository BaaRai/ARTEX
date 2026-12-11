export const queryKeys = {
  agents: () => ["agents"] as const,
  settings: () => ["settings"] as const,
  tools: () => ["tools"] as const,
  mcpServers: () => ["mcpServers"] as const,
  mcpTools: (id: number) => ["mcpTools", id] as const,
  resourceVisibilityOf: (kind: string) => ["resourceVisibility", kind] as const,
  resourceVisibility: (kind: string, id: number) => ["resourceVisibility", kind, id] as const,
  notifyChannels: () => ["notifyChannels"] as const,
};
