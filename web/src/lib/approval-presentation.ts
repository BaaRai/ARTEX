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

const utf8 = new TextEncoder();

// jsonb keeps object keys by UTF-8 length, then bytewise.
function jsonbKeyOrder(a: Uint8Array, b: Uint8Array): number {
  if (a.length !== b.length) return a.length - b.length;
  const at = a.findIndex((byte, i) => byte !== b[i]);
  return at < 0 ? 0 : a[at] - b[at];
}

// PostgreSQL's text form of a jsonb value. Uses its own stack, so the nesting of
// a tool input cannot overflow the call stack while the list renders.
function jsonbText(root: unknown): string {
  let out = "";
  const todo: ({ text: string } | { value: unknown })[] = [{ value: root }];
  for (let next = todo.pop(); next; next = todo.pop()) {
    if ("text" in next) {
      out += next.text;
      continue;
    }
    const { value } = next;
    if (value === null || typeof value !== "object") {
      out += JSON.stringify(value) ?? "null";
      continue;
    }
    const members = Array.isArray(value)
      ? value.map((item) => ({ label: "", item }))
      : Object.entries(value)
          .map(([key, item]) => ({ label: `${JSON.stringify(key)}: `, item, bytes: utf8.encode(key) }))
          .sort((a, b) => jsonbKeyOrder(a.bytes, b.bytes));
    const [open, close] = Array.isArray(value) ? "[]" : "{}";
    out += open;
    todo.push({ text: close });
    for (let i = members.length - 1; i >= 0; i--) {
      todo.push({ value: members[i].item }, { text: (i > 0 ? ", " : "") + members[i].label });
    }
  }
  return out;
}

// approvalInputMatches reports whether a tool input contains the keyword, ignoring
// case, by the rule the server applies to the stored input (likeContainsJSON in
// db/like.go): the query's backslashes and quotes are text, and its quotes may also
// be JSON's own when it holds a quoted key, as in "outcome": "blocked".
export function approvalInputMatches(input: unknown, query: string): boolean {
  if (input === undefined) return false;
  const text = jsonbText(input).toLowerCase();
  const escaped = query.toLowerCase().replaceAll("\\", "\\\\");
  return text.includes(escaped.replaceAll('"', '\\"')) || (jsonKeyPattern.test(query) && text.includes(escaped));
}
