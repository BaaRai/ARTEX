import type { Transport } from "./mcp-page.reducer";

export type ParseMcpEnvResult = { ok: true; env: Record<string, string> } | { ok: false; line: number };

const HEADER_NAME = /^[\w!#$%&'*+.^`|~-]+$/;
const HEADER_VALUE = /^[\t -~\u0080-\uffff]*$/;

/**
 * Parses the "one KEY=VALUE per line" field: environment variables of a stdio
 * server, request headers of a remote one. A line that cannot be read is
 * reported by its number; its text may hold a credential.
 */
export function parseMcpEnv(text: string, transport: Transport): ParseMcpEnvResult {
  const env = new Map<string, string>();
  for (const [index, line] of text.split("\n").entries()) {
    if (!line.trim()) continue;
    const idx = line.indexOf("=");
    const key = line.slice(0, Math.max(0, idx)).trim();
    const value = line.slice(idx + 1).trim();
    if (!key || (transport !== "stdio" && !(HEADER_NAME.test(key) && HEADER_VALUE.test(value))))
      return { ok: false, line: index + 1 };
    env.set(key, value);
  }
  return { ok: true, env: Object.fromEntries(env) };
}
