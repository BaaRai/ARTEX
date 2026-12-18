// A stand-in for the SDK query() boundary. It plays the part of the Claude Code
// CLI: it reads the session's prompt stream, yields SDK messages the test
// scripts, and calls host tools through a real MCP client connected to the
// session's in-process MCP server (tools/list, tools/call with the tool_use_id
// in _meta), exactly the surface the real CLI uses. No network.

import type { AccountInfo, McpSdkServerConfigWithInstance, ModelInfo, Options, SDKMessage, SDKUserMessage } from "@anthropic-ai/claude-agent-sdk";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { Bridge } from "../src/bridge.js";
import { createConfigDir, removeConfigDir } from "../src/env.js";
import type { BridgeEvent } from "../src/protocol.js";
import type { QueryLike } from "../src/session.js";
import { AsyncQueue } from "../src/util.js";

export interface FakeAccount {
  models: () => Promise<ModelInfo[]>;
  account: () => Promise<AccountInfo>;
}

export const FAKE_MODELS: ModelInfo[] = [
  { value: "default", resolvedModel: "claude-opus-5-5", displayName: "Default (recommended)", description: "Opus 5.5 · Most capable" },
  { value: "sonnet", resolvedModel: "claude-sonnet-5", displayName: "Sonnet", description: "Sonnet 5 · Everyday tasks" },
  { value: "claude-opus-4-8", displayName: "Opus 4.8", description: "" },
];

export class FakeQuery implements QueryLike {
  readonly out = new AsyncQueue<SDKMessage>();
  readonly prompts: SDKUserMessage[] = [];
  interrupts = 0;
  closed = false;
  private client: Client | undefined;
  private readonly inflight = new Set<AbortController>();
  private promptWaiters: (() => void)[] = [];

  constructor(
    readonly options: Options,
    prompt: AsyncIterable<SDKUserMessage>,
    private readonly fakeAccount: FakeAccount = {
      models: async () => FAKE_MODELS,
      account: async () => ({ tokenSource: "CLAUDE_CODE_OAUTH_TOKEN", apiProvider: "firstParty" }),
    },
  ) {
    void (async () => {
      for await (const p of prompt) {
        this.prompts.push(p);
        for (const w of this.promptWaiters.splice(0)) w();
      }
    })();
  }

  [Symbol.asyncIterator](): AsyncIterator<SDKMessage> {
    return this.out[Symbol.asyncIterator]();
  }

  supportedModels(): Promise<ModelInfo[]> {
    return this.fakeAccount.models();
  }

  accountInfo(): Promise<AccountInfo> {
    return this.fakeAccount.account();
  }

  async interrupt(): Promise<unknown> {
    this.interrupts++;
    this.abortAll();
    return { still_queued: [] };
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.abortAll();
    if (!this.out.isClosed) this.out.end();
  }

  /** The CLI process exiting on its own. */
  exit(): void {
    this.abortAll();
    if (!this.out.isClosed) this.out.end();
  }

  emit(...msgs: SDKMessage[]): void {
    for (const m of msgs) this.out.push(m);
  }

  async waitPrompts(n: number): Promise<void> {
    while (this.prompts.length < n) await new Promise<void>((r) => this.promptWaiters.push(r));
  }

  async mcp(): Promise<Client> {
    if (this.client) return this.client;
    const cfg = this.options.mcpServers?.artex as McpSdkServerConfigWithInstance | undefined;
    if (!cfg) throw new Error("no artex MCP server registered");
    const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
    await cfg.instance.connect(serverSide);
    const c = new Client({ name: "fake-cli", version: "0.0.0" });
    await c.connect(clientSide);
    this.client = c;
    return c;
  }

  /** Invokes a host tool the way the CLI does. Abortable by interrupt()/close()/abort(). */
  async callTool(name: string, args: Record<string, unknown>, toolUseId?: string, ctl = new AbortController()): Promise<CallToolResult> {
    const c = await this.mcp();
    this.inflight.add(ctl);
    try {
      return (await c.callTool(
        { name, arguments: args, ...(toolUseId ? { _meta: { "claudecode/toolUseId": toolUseId } } : {}) },
        undefined,
        { signal: ctl.signal, timeout: 60_000 },
      )) as CallToolResult;
    } finally {
      this.inflight.delete(ctl);
    }
  }

  private abortAll(): void {
    for (const c of this.inflight) c.abort(new Error("remote-cancel"));
    this.inflight.clear();
  }
}

// ---------------------------------------------------------------- SDK message builders

let uuidSeq = 0;
const base = () => ({ session_id: "fake-session", uuid: `00000000-0000-0000-0000-${String(++uuidSeq).padStart(12, "0")}` });

export function se(event: Record<string, unknown>): SDKMessage {
  return { type: "stream_event", event, parent_tool_use_id: null, ...base() } as unknown as SDKMessage;
}

export function messageStart(id: string, usage: Record<string, number> = { input_tokens: 10, cache_read_input_tokens: 0, cache_creation_input_tokens: 5, output_tokens: 1 }): SDKMessage {
  return se({ type: "message_start", message: { id, type: "message", role: "assistant", model: "claude-test", content: [], stop_reason: null, usage } });
}

export function textBlock(index: number, text: string): SDKMessage[] {
  return [
    se({ type: "content_block_start", index, content_block: { type: "text", text: "" } }),
    se({ type: "content_block_delta", index, delta: { type: "text_delta", text } }),
    se({ type: "content_block_stop", index }),
  ];
}

export function toolStart(index: number, id: string, modelName: string): SDKMessage {
  return se({ type: "content_block_start", index, content_block: { type: "tool_use", id, name: modelName, input: {} } });
}

export function toolArgs(index: number, input: unknown): SDKMessage[] {
  const json = JSON.stringify(input);
  const mid = Math.floor(json.length / 2);
  return [
    se({ type: "content_block_delta", index, delta: { type: "input_json_delta", partial_json: json.slice(0, mid) } }),
    se({ type: "content_block_delta", index, delta: { type: "input_json_delta", partial_json: json.slice(mid) } }),
    se({ type: "content_block_stop", index }),
  ];
}

export function messageEnd(stopReason: string, outputTokens = 7): SDKMessage[] {
  return [
    se({ type: "message_delta", delta: { stop_reason: stopReason, stop_sequence: null }, usage: { input_tokens: 10, cache_read_input_tokens: 0, cache_creation_input_tokens: 5, output_tokens: outputTokens } }),
    se({ type: "message_stop" }),
  ];
}

export function textTurn(id: string, text: string): SDKMessage[] {
  return [messageStart(id), ...textBlock(0, text), ...messageEnd("end_turn")];
}

export function resultMsg(extra: Record<string, unknown> = {}): SDKMessage {
  return { type: "result", subtype: "success", is_error: false, result: "", stop_reason: "end_turn", num_turns: 1, errors: [], ...base(), ...extra } as unknown as SDKMessage;
}

export function assistantError(error: string, text: string, extra: Record<string, unknown> = {}): SDKMessage {
  return {
    type: "assistant",
    error,
    message: { id: `msg_err_${uuidSeq}`, type: "message", role: "assistant", model: "<synthetic>", content: [{ type: "text", text }], stop_reason: "stop_sequence", usage: {} },
    parent_tool_use_id: null,
    ...base(),
    ...extra,
  } as unknown as SDKMessage;
}

export function toolResultFrame(toolUseId: string, text: string): SDKMessage {
  return {
    type: "user",
    message: { role: "user", content: [{ type: "tool_result", tool_use_id: toolUseId, content: [{ type: "text", text }] }] },
    parent_tool_use_id: null,
    ...base(),
  } as unknown as SDKMessage;
}

export function rateLimitEvent(info: Record<string, unknown>): SDKMessage {
  return { type: "rate_limit_event", rate_limit_info: info, ...base() } as unknown as SDKMessage;
}

// ---------------------------------------------------------------- bridge harness

const harnesses: Harness[] = [];

/** Closes every session the tests opened, so no temp working directory is left behind. */
export async function disposeAll(): Promise<void> {
  for (const h of harnesses.splice(0)) {
    await h.bridge.shutdown();
    removeConfigDir(h.configDir);
  }
}

export class Harness {
  readonly events: BridgeEvent[] = [];
  readonly queries: FakeQuery[] = [];
  readonly logs: string[] = [];
  readonly bridge: Bridge;
  readonly configDir: string;
  fakeAccount: FakeAccount = {
    models: async () => FAKE_MODELS,
    account: async () => ({ tokenSource: "CLAUDE_CODE_OAUTH_TOKEN", apiProvider: "firstParty" }),
  };
  private waiters: (() => void)[] = [];
  private queryWaiters: (() => void)[] = [];

  constructor(baseEnv: Record<string, string | undefined> = {}, tmpRoot = process.env.TMPDIR || process.env.TEMP || "/tmp") {
    this.configDir = createConfigDir(tmpRoot);
    this.bridge = new Bridge({
      queryFn: ({ prompt, options }) => {
        const q = new FakeQuery(options, prompt, this.fakeAccount);
        this.queries.push(q);
        for (const w of this.queryWaiters.splice(0)) w();
        return q;
      },
      emit: (ev) => {
        this.events.push(ev);
        for (const w of this.waiters.splice(0)) w();
      },
      log: (msg, fields) => this.logs.push(`${msg} ${JSON.stringify(fields ?? {})}`),
      baseEnv,
      tmpRoot,
      configDir: this.configDir,
      correlateWaitMs: 300,
      interruptWaitMs: 200,
      modelsTimeoutMs: 300,
    });
    harnesses.push(this);
  }

  send(cmd: unknown): Promise<void> {
    return this.bridge.handle(cmd);
  }

  /** Waits for an event matching pred that was emitted at or after index `from`. */
  async waitEvent<T extends BridgeEvent["type"]>(type: T, pred: (e: Extract<BridgeEvent, { type: T }>) => boolean = () => true, from = 0, timeoutMs = 3000): Promise<Extract<BridgeEvent, { type: T }>> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const hit = this.events.slice(from).find((e) => e.type === type && pred(e as Extract<BridgeEvent, { type: T }>));
      if (hit) return hit as Extract<BridgeEvent, { type: T }>;
      const left = deadline - Date.now();
      if (left <= 0) throw new Error(`timed out waiting for ${type}; events: ${JSON.stringify(this.events.map((e) => e.type))}`);
      await Promise.race([new Promise<void>((r) => this.waiters.push(r)), new Promise((r) => setTimeout(r, left))]);
    }
  }

  async query(n = 0): Promise<FakeQuery> {
    while (this.queries.length <= n) await new Promise<void>((r) => this.queryWaiters.push(r));
    return this.queries[n];
  }

  streamEvents(turn: string): Record<string, unknown>[] {
    return this.events.filter((e) => e.type === "stream" && e.turn === turn).map((e) => (e as { event: Record<string, unknown> }).event);
  }
}

export const tick = (ms = 10) => new Promise((r) => setTimeout(r, ms));
