export const queryKeys = {
  agents: () => ["agents"] as const,
  mcpServers: () => ["mcpServers"] as const,
  mcpTools: (id: number) => ["mcpTools", id] as const,
  resourceVisibilityOf: (kind: string) => ["resourceVisibility", kind] as const,
  resourceVisibility: (kind: string, id: number) => ["resourceVisibility", kind, id] as const,
  skills: () => ["skills"] as const,
  missingSkills: () => ["missingSkills"] as const,
  skillVisibilityAll: () => ["skillVisibility"] as const,
  skillVisibility: (name: string) => ["skillVisibility", name] as const,
  skillUsage: (name: string, limit: number) => ["skillUsage", name, limit] as const,
  readSkillFile: (name: string, file: string) => ["readSkillFile", name, file] as const,
};
