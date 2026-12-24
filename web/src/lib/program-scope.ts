// Program scope import, client side (#519).
//
// The server owns the mapping from a line to a scope row or a block rule, and
// the form asks it for a preview. These helpers cover what has to be instant
// while the operator types: splitting one pasted box on its headings, dropping
// the bullet in front of a line so a pasted page does not look invalid, and
// counting what is there. They are the same rules the Go side applies
// (db/program_scope.go), so the form does not show one thing and save another.

export type ProgramScopeDirection = "in" | "out";

export type ProgramScopeEntry = {
  direction: ProgramScopeDirection;
  line: number;
  raw: string;
  kind: string;
  value: string;
  note?: string;
};

// Line numbers restart in each box, so an issue or a warning carries the section
// it came from: two different lines would otherwise both read "line 2".
export type ProgramScopeIssue = { section?: ProgramScopeDirection; line: number; raw: string; error: string };
export type ProgramScopeWarning = { section?: ProgramScopeDirection; line: number; raw: string; message: string };

export type ProgramScopePreview = {
  entries: ProgramScopeEntry[];
  issues: ProgramScopeIssue[];
  warnings: ProgramScopeWarning[];
  in_scope_count: number;
  out_scope_count: number;
};

export type ProgramScopeMode = "one-box" | "two-boxes";

export type ProgramScopeDraft = {
  in_scope: string;
  out_scope: string;
  text: string;
};

export const EMPTY_PROGRAM_SCOPE_PREVIEW: ProgramScopePreview = {
  entries: [],
  issues: [],
  warnings: [],
  in_scope_count: 0,
  out_scope_count: 0,
};

// The form's own state for the box. It lives here rather than in the component
// so the task-form reducer can hold it without importing React.
export type ProgramScopeValue = {
  mode: ProgramScopeMode;
  text: string;
  inScope: string;
  outScope: string;
  name: string;
  sourceURL: string;
  savedProgramID: number;
  save: boolean;
};

export const EMPTY_PROGRAM_SCOPE_VALUE: ProgramScopeValue = {
  mode: "one-box",
  text: "",
  inScope: "",
  outScope: "",
  name: "",
  sourceURL: "",
  savedProgramID: 0,
  save: false,
};

// Request paths for the program scope endpoints. apiFetch adds the /api prefix
// itself, so a path that carries it is requested as /api/api/... and 404s
// against the router.
export const PROGRAM_SCOPE_PATHS = {
  preview: "/program-scope/preview",
  programs: "/program-scopes",
  program: (id: number) => `/program-scopes/${id}`,
} as const;

export const MAX_PROGRAM_SCOPE_LINES = 500;
export const MAX_PROGRAM_SCOPE_LINE_LENGTH = 1024;

const HEADING_IN = new Set(["in scope", "inscope", "in scope assets", "scope"]);
const HEADING_OUT = new Set(["out of scope", "outofscope", "out scope", "outscope", "out of scope assets"]);
const BULLETS = ["-", "•", "+", "–", "—", "·", ">"];

// programScopeHeading recognizes a section heading on a pasted program page.
export function programScopeHeading(line: string): ProgramScopeDirection | null {
  let text = line.trim().replace(/^#+/, "").trim();
  text = text.replace(/^[*_\s]+|[*_\s]+$/g, "");
  text = text.replace(/:$/, "").trim();
  const paren = text.indexOf("(");
  if (paren > 0 && text.endsWith(")")) text = text.slice(0, paren).trim();
  const key = text.toLowerCase().replace(/[-_]/g, " ").split(/\s+/).filter(Boolean).join(" ");
  if (HEADING_IN.has(key)) return "in";
  if (HEADING_OUT.has(key)) return "out";
  return null;
}

// splitProgramScopeText splits one pasted box on its headings. found is false
// when the text carries neither, which the form reports instead of guessing
// which side a line belongs to.
export function splitProgramScopeText(text: string): { inScope: string; outScope: string; found: boolean } {
  const inLines: string[] = [];
  const outLines: string[] = [];
  let current: ProgramScopeDirection | null = null;
  let found = false;
  for (const line of text.split("\n")) {
    const heading = programScopeHeading(line);
    if (heading) {
      current = heading;
      found = true;
      continue;
    }
    if (current === "in") inLines.push(line);
    else if (current === "out") outLines.push(line);
  }
  return { inScope: inLines.join("\n"), outScope: outLines.join("\n"), found };
}

// cutProgramScopeNumber drops a leading "1." / "1)" / "1:" list marker. It
// requires whitespace after the marker, so an address keeps its first octet.
function cutProgramScopeNumber(value: string): string | null {
  const match = /^(\d{1,3})[.):]\s+/.exec(value);
  return match ? value.slice(match[0].length) : null;
}

// cleanProgramScopeLine removes the list decoration a scope page carries: the
// bullet or number in front of an entry and a trailing comma or semicolon.
export function cleanProgramScopeLine(line: string): string {
  let value = line.replace(/^\ufeff/, "").trim();
  for (;;) {
    let next = value;
    for (const bullet of BULLETS) {
      if (next.startsWith(bullet)) next = next.slice(bullet.length).trim();
    }
    // A leading "*" is a bullet only when it is not the wildcard of
    // "*.example.com": dropping that one changes what the line means.
    if (next.startsWith("*") && !next.startsWith("*.")) next = next.slice(1).trim();
    const withoutNumber = cutProgramScopeNumber(next);
    if (withoutNumber !== null) next = withoutNumber;
    if (next === value) break;
    value = next;
  }
  return value.replace(/[ \t,;]+$/, "");
}

// programScopeLineCount counts the entries a box would send: the lines that are
// not blank once the list decoration is gone.
export function programScopeLineCount(text: string): number {
  return text.split("\n").filter((line) => cleanProgramScopeLine(line) !== "").length;
}

// programScopeDraft turns the form state into the request body the server
// expects. One box keeps the text as typed, because the server splits it the
// same way; two boxes send the two lists.
export function programScopeDraft(
  mode: ProgramScopeMode,
  value: { text: string; inScope: string; outScope: string },
): ProgramScopeDraft {
  if (mode === "one-box") {
    // The box carries its own headings; the server splits it exactly as the
    // preview did, so the text travels unchanged.
    return { text: value.text, in_scope: "", out_scope: "" };
  }
  return { text: "", in_scope: value.inScope, out_scope: value.outScope };
}

// normalizeProgramScopePreview turns whatever the endpoint answered into a full
// preview. A server that omits a field, and http() answering undefined for a 204
// or an empty body, both end up here rather than in the renderer.
export function normalizeProgramScopePreview(
  body: Partial<ProgramScopePreview> | undefined | null,
): ProgramScopePreview {
  const entries = body?.entries ?? [];
  return {
    entries,
    issues: body?.issues ?? [],
    warnings: body?.warnings ?? [],
    in_scope_count: body?.in_scope_count ?? entries.filter((entry) => entry.direction === "in").length,
    out_scope_count: body?.out_scope_count ?? entries.filter((entry) => entry.direction === "out").length,
  };
}

// programScopeSummary is the one-line description of a preview shown next to
// the box, so the operator does not have to count rows. It is total over a
// partial body: the mock layer answers an unmatched route with {}, which is
// truthy, so a guard on the object itself would not have caught it.
export function programScopeSummary(preview: Partial<ProgramScopePreview> | undefined): {
  inScope: number;
  outOfScope: number;
  issues: number;
  warnings: number;
} {
  return {
    inScope: preview?.in_scope_count ?? 0,
    outOfScope: preview?.out_scope_count ?? 0,
    issues: preview?.issues?.length ?? 0,
    warnings: preview?.warnings?.length ?? 0,
  };
}

// programScopeSectionLabel names the section the way the server does, so a
// message from the preview and the same message in a refusal read alike.
export function programScopeSectionLabel(section: ProgramScopeDirection | undefined): string {
  return section === "out" ? "Out of scope" : "In scope";
}

// programScopeIssueText is the sentence shown for a line that cannot be read.
export function programScopeIssueText(issue: ProgramScopeIssue): string {
  if (issue.line <= 0) return issue.error;
  return `${programScopeSectionLabel(issue.section)} line ${issue.line}: ${issue.error}`;
}

// programScopeWarningText is the sentence shown for a warning.
export function programScopeWarningText(warning: ProgramScopeWarning): string {
  if (warning.line <= 0) return warning.message;
  return `${programScopeSectionLabel(warning.section)} line ${warning.line}: ${warning.message}`;
}

// programScopeEntryKindLabel is the short label for the column that says what a
// line becomes. The server sends the kind; the labels stay here so the table
// reads in one language.
export function programScopeEntryKindLabel(kind: string): string {
  switch (kind) {
    case "root_domain":
      return "Root domain";
    case "subdomain":
      return "Subdomain";
    case "exact_host":
      return "Exact host";
    case "ip":
      return "IP";
    case "cidr":
      return "CIDR";
    case "icp":
      return "ICP";
    case "keyword":
      return "Keyword";
    case "domain_suffix":
      return "Domain + subdomains";
    case "exact_domain":
      return "Exact domain";
    case "exact_ip":
      return "Exact IP";
    case "exact_url":
      return "Exact URL";
    default:
      return kind;
  }
}

// previewProgramScope builds a preview without the server, for mock mode. The
// server stays the authority in a real install (db/program_scope.go); this exists
// so the demo shows a real per-line table instead of a canned one, and it follows
// the same mapping: a registrable domain or a wildcard is a root domain row, a
// host on its own a subdomain row, and out of scope a domain becomes a suffix
// rule while a single host stays exact.
export function previewProgramScope(value: { text: string; in_scope: string; out_scope: string }): ProgramScopePreview {
  const oneBox = value.text.trim() !== "" && value.in_scope.trim() === "" && value.out_scope.trim() === "";
  const split = oneBox
    ? splitProgramScopeText(value.text)
    : { inScope: value.in_scope, outScope: value.out_scope, found: true };
  const entries: ProgramScopeEntry[] = [];
  const issues: ProgramScopeIssue[] = [];
  const warnings: ProgramScopeWarning[] = [];
  const seen = new Map<string, number>();

  const collect = (text: string, direction: ProgramScopeDirection) => {
    text.split("\n").forEach((raw, index) => {
      const line = index + 1;
      const cleaned = cleanProgramScopeLine(raw);
      if (cleaned === "") return;
      if (programScopeHeading(raw)) return;
      if (cleaned.length > MAX_PROGRAM_SCOPE_LINE_LENGTH) {
        issues.push({
          section: direction,
          line,
          raw: cleaned.slice(0, 64),
          error: `line is longer than ${MAX_PROGRAM_SCOPE_LINE_LENGTH} bytes`,
        });
        return;
      }
      const mapped = direction === "in" ? mapInScopeLine(cleaned) : mapOutOfScopeLine(cleaned);
      if ("error" in mapped) {
        issues.push({ section: direction, line, raw: cleaned, error: mapped.error });
        return;
      }
      const key = `${direction}|${mapped.kind}|${mapped.value}`;
      const first = seen.get(key);
      if (first !== undefined) {
        warnings.push({ section: direction, line, raw: cleaned, message: `duplicate of line ${first}` });
        return;
      }
      seen.set(key, line);
      entries.push({ direction, line, raw: cleaned, kind: mapped.kind, value: mapped.value, note: mapped.note });
    });
  };

  collect(split.inScope, "in");
  collect(split.outScope, "out");
  return {
    entries,
    issues,
    warnings,
    in_scope_count: entries.filter((entry) => entry.direction === "in").length,
    out_scope_count: entries.filter((entry) => entry.direction === "out").length,
  };
}

type MappedLine = { kind: string; value: string; note?: string } | { error: string };

function hostOf(value: string): { host: string; wildcard: boolean; path: string } | null {
  let rest = value.trim();
  const wildcard = rest.startsWith("*.");
  if (wildcard) rest = rest.slice(2);
  const scheme = /^https?:\/\//i.exec(rest);
  if (scheme) rest = rest.slice(scheme[0].length);
  const cut = rest.search(/[/?#]/);
  const host = (cut < 0 ? rest : rest.slice(0, cut)).split(":")[0].toLowerCase();
  const path = cut < 0 ? "" : rest.slice(cut);
  if (host === "" || !host.includes(".")) return null;
  return { host, wildcard, path };
}

function mapInScopeLine(line: string): MappedLine {
  const cidr = /^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(line);
  if (cidr) return { kind: "cidr", value: line };
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(line)) return { kind: "ip", value: `${line}/32` };
  const host = hostOf(line);
  if (!host) return { error: `not recognizable as a valid domain/IP/CIDR: ${line}` };
  if (host.wildcard) return { kind: "root_domain", value: host.host, note: "the domain and its subdomains" };
  const labels = host.host.split(".");
  if (labels.length === 2) return { kind: "root_domain", value: host.host };
  return { kind: "subdomain", value: host.host };
}

function mapOutOfScopeLine(line: string): MappedLine {
  if (/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(line)) return { kind: "cidr", value: line };
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(line)) return { kind: "exact_ip", value: line };
  if (!/^https?:\/\//i.test(line) && line.includes("/")) {
    return { error: `a URL out of scope needs its scheme, e.g. https://${line.replace(/^\/+/, "")}` };
  }
  const host = hostOf(line);
  if (!host) return { error: `not a domain, IP, CIDR or URL: ${line}` };
  if (host.path !== "" && host.path !== "/")
    return { kind: "exact_url", value: line, note: "this URL only, not the host" };
  const labels = host.host.split(".");
  if (host.wildcard || labels.length === 2) {
    return { kind: "domain_suffix", value: host.host, note: "the domain and its subdomains" };
  }
  return { kind: "exact_domain", value: host.host, note: "this host only" };
}
