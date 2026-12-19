import { mergePatch, setSlice } from "@/lib/reducers/slice";
import type { MCPServer } from "@/lib/types";

export type Transport = "stdio" | "http" | "sse";
export type AuthMode = "none" | "bearer" | "apikey";
export type FormState = {
  name: string;
  transport: Transport;
  command: string;
  args: string;
  url: string;
  env: string;
  insecure: boolean;
  timeoutSeconds: string;
  caCert: string;
  eagerSchema: boolean;
  authMode: AuthMode;
  authHeader: string;
  authValue: string;
};
export const emptyForm: FormState = {
  name: "",
  transport: "stdio",
  command: "",
  args: "",
  url: "",
  env: "",
  insecure: false,
  timeoutSeconds: "",
  caCert: "",
  eagerSchema: false,
  authMode: "none",
  authHeader: "X-API-Key",
  authValue: "",
};

export type MCPEditorTab = "config" | "tools";

export type ServerEditor = {
  open: boolean;
  /** Server being edited; null = add mode. */
  editing: MCPServer | null;
  tab: MCPEditorTab;
  form: FormState;
};

export type MCPPageState = {
  editor: ServerEditor;
};

export type MCPPageAction =
  | { type: "newServerOpened" }
  | { type: "editServerOpened"; server: MCPServer; form: FormState }
  | { type: "editorChanged"; patch: Partial<Pick<ServerEditor, "open" | "tab">> }
  | { type: "formFieldChanged"; patch: Partial<FormState> };

export const initialMCPPageState: MCPPageState = {
  editor: { open: false, editing: null, tab: "config", form: emptyForm },
};

export function mcpPageReducer(state: MCPPageState, action: MCPPageAction): MCPPageState {
  switch (action.type) {
    case "newServerOpened":
      return { ...state, editor: { open: true, editing: null, tab: "config", form: emptyForm } };
    case "editServerOpened":
      return { ...state, editor: { open: true, editing: action.server, tab: "config", form: action.form } };
    case "editorChanged":
      return setSlice(state, "editor", mergePatch<ServerEditor>(state.editor, action.patch));
    case "formFieldChanged":
      return { ...state, editor: { ...state.editor, form: { ...state.editor.form, ...action.patch } } };
  }
}

/**
 * setHeader replaces a header by case-insensitive name, so an editor that shows
 * "authorization" in the raw text cannot leave a second Authorization entry
 * whose winner depends on map order.
 */
export function setHeader(headers: Record<string, string>, name: string, value: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() !== name.toLowerCase()) out[k] = v;
  }
  out[name] = value;
  return out;
}

/** What the MCP card says about one server's reachability. */
export type MCPConnectionState = "agent_access" | "down" | "ok" | "unknown";

/**
 * runningSandboxMode is the mode this process actually runs now (a stored
 * choice only applies after a restart), falling back to the stored choice and
 * then the secure default. An empty string means "never set".
 */
export function runningSandboxMode(s: { sandbox_mode?: string; sandbox_mode_effective?: string }): string {
  if (s.sandbox_mode_effective) return s.sandbox_mode_effective;
  if (s.sandbox_mode) return s.sandbox_mode;
  return "required";
}

/**
 * mcpConnectionState decides the health badge of one MCP server.
 *
 * While the sandbox is required the panel deliberately never starts a stdio
 * MCP (the task runner does, inside tasks), so its health columns are not a
 * connection state and "not connected" would be misleading: the honest label
 * is agent access. With the sandbox off the panel connects directly, so the
 * recorded attempt is shown as before.
 */
export function mcpConnectionState(
  server: Pick<MCPServer, "transport" | "last_connect_ok">,
  sandboxRequired: boolean,
): MCPConnectionState {
  if (sandboxRequired && server.transport === "stdio") return "agent_access";
  if (server.last_connect_ok === false) return "down";
  if (server.last_connect_ok === true) return "ok";
  return "unknown";
}
