// Entry point: started by the Go provider as a child process. Commands arrive
// as newline-delimited JSON on stdin, events leave on stdout, logs go to stderr.
// When stdin closes (the host exited or dropped us) every session is closed and
// the process exits, so no Claude Code child outlives its host.

import { readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { query } from "@anthropic-ai/claude-agent-sdk";
import { Bridge } from "./bridge.js";
import { createConfigDir, removeConfigDir } from "./env.js";
import { scrub } from "./errors.js";
import { PROTOCOL_VERSION, type BridgeEvent } from "./protocol.js";
import type { QueryFn } from "./session.js";

function log(msg: string, fields?: Record<string, unknown>): void {
  const line = fields ? `${msg} ${JSON.stringify(fields)}` : msg;
  process.stderr.write(`[claude-bridge] ${scrub(line)}\n`);
}

let stdoutBroken = false;
function emit(ev: BridgeEvent): void {
  if (stdoutBroken) return;
  process.stdout.write(`${JSON.stringify(ev)}\n`);
}
process.stdout.on("error", () => {
  // The host went away; stdin closing will shut us down.
  stdoutBroken = true;
});

function sdkVersion(): string {
  try {
    const entry = fileURLToPath(import.meta.resolve("@anthropic-ai/claude-agent-sdk"));
    const pkg = JSON.parse(readFileSync(join(dirname(entry), "package.json"), "utf8")) as { version?: string };
    return pkg.version ?? "unknown";
  } catch {
    return "unknown";
  }
}

const tmpRoot = tmpdir();
const configDir = createConfigDir(tmpRoot);
process.on("exit", () => removeConfigDir(configDir));

const bridge = new Bridge({
  queryFn: query as unknown as QueryFn,
  emit,
  log,
  baseEnv: process.env,
  tmpRoot,
  configDir,
});

let stopping = false;
async function stop(code: number): Promise<void> {
  if (stopping) return;
  stopping = true;
  await bridge.shutdown();
  // Let the SDK tear its CLI children down before exiting.
  setTimeout(() => process.exit(code), 200).unref();
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  if (!line.trim()) return;
  let cmd: unknown;
  try {
    cmd = JSON.parse(line);
  } catch {
    emit({ type: "error", message: "command is not valid JSON" });
    return;
  }
  void bridge.handle(cmd);
  if ((cmd as { type?: unknown })?.type === "shutdown") void stop(0);
});
rl.on("close", () => void stop(0));
process.on("SIGTERM", () => void stop(0));
process.on("SIGINT", () => void stop(0));
process.on("uncaughtException", (e) => {
  log("uncaught exception", { message: String(e?.message ?? e) });
  void stop(1);
});
process.on("unhandledRejection", (e) => {
  log("unhandled rejection", { message: String((e as Error)?.message ?? e) });
});

emit({ type: "ready", protocol: PROTOCOL_VERSION, sdk_version: sdkVersion() });
