export type ParseMcpEnvResult = { ok: true; env: Record<string, string> };

/**
 * Parses the "one KEY=VALUE per line" field: environment variables of a stdio
 * server, request headers of a remote one.
 */
export function parseMcpEnv(text: string): ParseMcpEnvResult {
  const env: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const idx = trimmed.indexOf("=");
    if (idx > 0) {
      const key = trimmed.slice(0, idx).trim();
      if (key) env[key] = trimmed.slice(idx + 1).trim();
    }
  }
  return { ok: true, env };
}
