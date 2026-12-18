// Command dispatch: maps protocol commands onto sessions. Commands come from the
// Go provider only, so validation is about failing loudly on a version mismatch
// rather than about untrusted input.

import { oauthToken } from "./env.js";
import { bridgeError, scrub } from "./errors.js";
import { listModels } from "./models.js";
import type { BridgeEvent, Command, SessionOptions, TextBlock, ToolResult } from "./protocol.js";
import { Session, type QueryFn } from "./session.js";

export interface BridgeDeps {
  queryFn: QueryFn;
  emit: (ev: BridgeEvent) => void;
  log: (msg: string, fields?: Record<string, unknown>) => void;
  baseEnv: Readonly<Record<string, string | undefined>>;
  tmpRoot: string;
  configDir: string;
  correlateWaitMs?: number;
  interruptWaitMs?: number;
  modelsTimeoutMs?: number;
}

export class Bridge {
  readonly sessions = new Map<string, Session>();
  private readonly jobs = new Set<Promise<void>>();
  private readonly stopping = new AbortController();

  constructor(private readonly deps: BridgeDeps) {}

  /** Handles one decoded command line. Never throws. */
  async handle(raw: unknown): Promise<void> {
    const cmd = raw as Command;
    try {
      switch (cmd?.type) {
        case "open":
          return this.open(cmd.session, cmd.turn, cmd.options, cmd.prompt);
        case "continue":
          return this.continue(cmd.session, cmd.turn, cmd.tool_results, cmd.prompt);
        case "interrupt":
          await this.sessions.get(String(cmd.session))?.interrupt();
          return;
        case "close":
          this.sessions.get(String(cmd.session))?.close("closed by the host");
          return;
        case "models":
          if (typeof cmd.id !== "string" || !cmd.id) {
            this.deps.emit({ type: "error", message: "models needs an id" });
            return;
          }
          if (!oauthToken(cmd.options?.oauth_token)) {
            const error = bridgeError("bad_request", "models needs options.oauth_token");
            this.deps.emit({ type: "error", id: cmd.id, message: error.message, error });
            return;
          }
          {
            const job = listModels(cmd.id, cmd.options, { ...this.deps, timeoutMs: this.deps.modelsTimeoutMs, signal: this.stopping.signal });
            this.jobs.add(job);
            try {
              await job;
            } finally {
              this.jobs.delete(job);
            }
          }
          return;
        case "shutdown":
          await this.shutdown();
          return;
        default:
          this.deps.emit({ type: "error", message: `unknown command type ${JSON.stringify((cmd as { type?: unknown })?.type ?? null)}` });
      }
    } catch (e) {
      const message = scrub(String((e as Error)?.message ?? e));
      this.deps.log("command failed", { type: (cmd as { type?: unknown })?.type, message });
      this.deps.emit({ type: "error", ...(typeof (cmd as { session?: unknown })?.session === "string" ? { session: (cmd as { session: string }).session } : {}), message });
    }
  }

  private open(id: string, turn: string, options: SessionOptions, prompt: TextBlock[]): void {
    if (typeof id !== "string" || !id || typeof turn !== "string" || !turn) {
      this.deps.emit({ type: "error", message: "open needs session and turn" });
      return;
    }
    if (this.sessions.has(id)) {
      this.deps.emit({ type: "turn_error", session: id, turn, error: bridgeError("bad_request", "session already open") });
      return;
    }
    if (!oauthToken(options?.oauth_token)) {
      this.deps.emit({ type: "turn_error", session: id, turn, error: bridgeError("bad_request", "open needs options.oauth_token") });
      return;
    }
    const opts: SessionOptions = {
      ...options,
      system: String(options?.system ?? ""),
      tools: Array.isArray(options?.tools) ? options.tools : [],
    };
    const s = new Session(id, opts, {
      queryFn: this.deps.queryFn,
      emit: this.deps.emit,
      log: this.deps.log,
      baseEnv: this.deps.baseEnv,
      tmpRoot: this.deps.tmpRoot,
      configDir: this.deps.configDir,
      correlateWaitMs: this.deps.correlateWaitMs,
      interruptWaitMs: this.deps.interruptWaitMs,
      onClosed: (closed) => {
        if (this.sessions.get(closed.id) === closed) this.sessions.delete(closed.id);
      },
    });
    this.sessions.set(id, s);
    s.start(turn, Array.isArray(prompt) ? prompt : []);
  }

  private continue(id: string, turn: string, toolResults: ToolResult[] | undefined, prompt: TextBlock[] | undefined): void {
    const s = this.sessions.get(String(id));
    if (!s) {
      // Closed (desync, idle CLI exit) before the host noticed: the host rebuilds.
      this.deps.emit({ type: "turn_error", session: String(id), turn: String(turn), error: bridgeError("session_ended", "no such session") });
      return;
    }
    s.continueTurn(String(turn), Array.isArray(toolResults) ? toolResults : undefined, Array.isArray(prompt) ? prompt : undefined);
  }

  /** Closes every session (their CLI processes exit with them). */
  async shutdown(): Promise<void> {
    this.stopping.abort();
    for (const s of [...this.sessions.values()]) s.close("sidecar shutting down");
    await Promise.allSettled([...this.jobs]);
  }
}
