type ApprovalPresentationRow = {
  tool_name?: string;
  reason?: string;
};

type ApprovalCommandRow = {
  tool_name?: string;
  tool_input?: Record<string, unknown> | null;
  effective_command?: string;
};

const titlePrefix = "Title: ";

// approvalTitle promotes the backend's persisted action-specific title. Older
// rows and non-target asks retain a useful tool-specific fallback.
export function approvalTitle(row: ApprovalPresentationRow | null | undefined, fallbackTool = ""): string {
  const first = row?.reason?.split("\n", 1)[0]?.trim();
  if (first?.startsWith(titlePrefix) && first.length > titlePrefix.length) return first.slice(titlePrefix.length);
  const tool = (row?.tool_name ? row.tool_name : undefined) ?? fallbackTool;
  switch (tool) {
    case "Bash":
    case "bash":
    case "shell_open":
    case "shell_send":
    case "Monitor":
      return "Review shell command";
    case "py_exec":
      return "Review Python code";
    case "WebFetch":
      return "Review HTTP request";
    default:
      return tool ? `Review ${tool} request` : "Review agent request";
  }
}

// approvalReason removes a promoted title from the detail body while leaving
// legacy and rule-authored reasons byte-for-byte unchanged.
export function approvalReason(reason: string | undefined): string {
  if (!reason?.startsWith(titlePrefix)) return reason ?? "";
  const newline = reason.indexOf("\n");
  return newline < 0 ? "" : reason.slice(newline + 1);
}

// approvalCommand prefers the backend's canonical effective_command (derived
// with Go struct decoding so case-colliding JSON keys, shell_send decoding, and
// ExecuteExtraTool unwrapping match execution) and falls back to raw tool_input
// extraction when absent.
export function approvalCommand(
  row: ApprovalCommandRow | null | undefined,
  detail?: ApprovalCommandRow | null | undefined,
): string | undefined {
  if (typeof row?.effective_command === "string" && row.effective_command.length > 0) {
    return row.effective_command;
  }
  if (typeof detail?.effective_command === "string" && detail.effective_command.length > 0) {
    return detail.effective_command;
  }
  const source = row ?? detail;
  if (!source) return undefined;
  const raw = source.tool_name === "py_exec" ? source.tool_input?.code : source.tool_input?.command;
  return typeof raw === "string" && raw.length > 0 ? raw : undefined;
}

// approvalArgumentsPreview prefers effective_command when non-empty so the
// overview table shows the canonical command before a row is expanded.
export function approvalArgumentsPreview(row: ApprovalCommandRow | null | undefined): string {
  if (typeof row?.effective_command === "string" && row.effective_command.length > 0) {
    return row.effective_command;
  }
  return JSON.stringify(row?.tool_input ?? {});
}

// A quoted key and its separator, as in "outcome": (same rule as db/like.go).
const jsonKeyPattern = /"[^"]*"\s*:/;

// Search runs while the list renders, so stop well before deep nesting could overflow the stack.
const maxSearchDepth = 200;

// PostgreSQL's text form of a jsonb value: ": " and ", " as separators, and object
// keys by UTF-8 length, then bytewise.
function jsonbText(value: unknown, depth = 0): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (depth >= maxSearchDepth) return "";
  if (Array.isArray(value)) return `[${value.map((item) => jsonbText(item, depth + 1)).join(", ")}]`;
  const utf8 = new TextEncoder();
  const members = Object.entries(value).map(([key, item]) => ({ key, item, bytes: utf8.encode(key) }));
  members.sort((a, b) => {
    if (a.bytes.length !== b.bytes.length) return a.bytes.length - b.bytes.length;
    const at = a.bytes.findIndex((byte, i) => byte !== b.bytes[i]);
    return at < 0 ? 0 : a.bytes[at] - b.bytes[at];
  });
  return `{${members.map(({ key, item }) => `${JSON.stringify(key)}: ${jsonbText(item, depth + 1)}`).join(", ")}}`;
}

// approvalInputSearchText flattens a tool input into text for keyword search:
// its keys and decoded values, so a query such as C:\Users\a.txt matches an input
// whose JSON form doubles the backslashes. The JSON form itself is added only for
// a query that holds a key; otherwise its delimiter quotes would match any input.
export function approvalInputSearchText(input: unknown, query: string): string {
  const parts: string[] = [];
  const walk = (value: unknown, depth: number) => {
    if (value === undefined) return;
    if (value === null || typeof value !== "object") parts.push(String(value));
    else if (depth >= maxSearchDepth) return;
    else if (Array.isArray(value)) for (const item of value) walk(item, depth + 1);
    else
      for (const [key, item] of Object.entries(value)) {
        parts.push(key);
        walk(item, depth + 1);
      }
  };
  walk(input, 0);
  if (input !== undefined && jsonKeyPattern.test(query)) {
    // The query's backslashes are literal, so undouble the ones JSON adds.
    parts.push(jsonbText(input).replaceAll("\\\\", "\\"));
  }
  return parts.join(" ");
}
