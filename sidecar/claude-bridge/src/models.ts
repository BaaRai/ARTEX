// The models command: the SDK's model list for a token, from a CLI that never
// starts a turn (the host's fallback when the Models API gives none).

import { mkdtempSync } from "node:fs";
import { rm } from "node:fs/promises";
import { join } from "node:path";
import type { AccountInfo, ModelInfo, SDKUserMessage } from "@anthropic-ai/claude-agent-sdk";
import { oauthToken, sdkEnv } from "./env.js";
import { bridgeError, classifyText, scrub } from "./errors.js";
import { CLI_BUILTIN_TOOLS } from "./names.js";
import type { BridgeError, BridgeEvent, ModelEntry, ModelsOptions } from "./protocol.js";
import type { QueryFn, QueryLike } from "./session.js";

export const MODELS_TIMEOUT_MS = 30_000;

export interface ModelsDeps {
  queryFn: QueryFn;
  emit: (ev: BridgeEvent) => void;
  log: (msg: string, fields?: Record<string, unknown>) => void;
  baseEnv: Readonly<Record<string, string | undefined>>;
  tmpRoot: string;
  configDir: string;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export async function listModels(id: string, options: ModelsOptions | undefined, deps: ModelsDeps): Promise<void> {
  const timeoutMs = deps.timeoutMs ?? MODELS_TIMEOUT_MS;
  let release!: () => void;
  const idle = new Promise<void>((r) => {
    release = r;
  });
  async function* prompt(): AsyncGenerator<SDKUserMessage> {
    await idle; // never yields: no turn, no model request
  }
  let cwd: string | undefined;
  let q: QueryLike | undefined;
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new ModelsTimeout(timeoutMs)), timeoutMs);
    const stop = () => reject(new Error("the sidecar is shutting down"));
    if (deps.signal?.aborted) stop();
    else deps.signal?.addEventListener("abort", stop, { once: true });
  });
  timeout.catch(() => undefined);
  try {
    cwd = mkdtempSync(join(deps.tmpRoot, "artex-claude-bridge-"));
    q = deps.queryFn({
      prompt: prompt(),
      options: {
        tools: [],
        disallowedTools: [...CLI_BUILTIN_TOOLS],
        permissionMode: "dontAsk",
        settingSources: [],
        strictMcpConfig: true,
        persistSession: false,
        cwd,
        env: sdkEnv(deps.baseEnv, { oauthToken: oauthToken(options?.oauth_token), configDir: deps.configDir, proxy: options?.proxy }),
        stderr: (s: string) => {
          const line = scrub(s);
          if (line) deps.log("cli stderr", { models: id, line });
        },
      },
    });
    const query = q;
    const models = await Promise.race([query.supportedModels(), timeout]);
    const account = await Promise.race([query.accountInfo(), timeout]).catch(() => undefined);
    if (notLoggedIn(account)) {
      fail(deps, id, bridgeError("auth", "not logged in: the Claude Code CLI did not take the oauth_token"));
      return;
    }
    deps.emit({ type: "models", id, models: modelEntries(models) });
  } catch (e) {
    fail(deps, id, e instanceof ModelsTimeout ? bridgeError("unknown", e.message) : classifyText(String((e as Error)?.message ?? e)));
  } finally {
    clearTimeout(timer);
    release();
    try {
      q?.close();
    } catch {
      // already gone
    }
    // The CLI may still hold the directory for a moment after close (EBUSY on Windows).
    if (cwd) await rm(cwd, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }).catch(() => undefined);
  }
}

class ModelsTimeout extends Error {
  constructor(ms: number) {
    super(`the model list did not arrive within ${Math.round(ms / 1000)}s`);
  }
}

function fail(deps: ModelsDeps, id: string, error: BridgeError): void {
  deps.log("models failed", { models: id, kind: error.kind, message: error.message });
  deps.emit({ type: "error", id, message: error.message, error });
}

function notLoggedIn(a: AccountInfo | undefined): boolean {
  return !!a && a.tokenSource === "none" && !a.apiKeySource && !a.email;
}

export function modelEntries(models: unknown): ModelEntry[] {
  if (!Array.isArray(models)) return [];
  const str = (v: unknown) => (typeof v === "string" && v.trim() ? v.trim().slice(0, 300) : undefined);
  const out: ModelEntry[] = [];
  for (const m of models as Partial<ModelInfo>[]) {
    const value = str(m?.value);
    if (!value) continue;
    const e: ModelEntry = { value };
    const resolved = str(m.resolvedModel);
    const name = str(m.displayName);
    const description = str(m.description);
    if (resolved) e.resolved_model = resolved;
    if (name) e.display_name = name;
    if (description) e.description = description;
    out.push(e);
  }
  return out;
}
