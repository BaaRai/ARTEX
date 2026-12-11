export const queryKeys = {
  agents: () => ["agents"] as const,
  mcpServers: () => ["mcpServers"] as const,
  mcpTools: (id: number) => ["mcpTools", id] as const,
  resourceVisibilityOf: (kind: string) => ["resourceVisibility", kind] as const,
  resourceVisibility: (kind: string, id: number) => ["resourceVisibility", kind, id] as const,
  tools: () => ["tools"] as const,
  llmProfiles: () => ["llmProfiles"] as const,
  interceptRules: () => ["interceptRules"] as const,
  interceptGetToolConfig: () => ["interceptGetToolConfig"] as const,
  interceptGetJudgeConfig: () => ["interceptGetJudgeConfig"] as const,
  interceptJudgeUsage: (days: number) => ["interceptJudgeUsage", days] as const,
  assetInterceptRules: () => ["assetInterceptRules"] as const,
};
