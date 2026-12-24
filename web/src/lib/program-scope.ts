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

export type ProgramScopeIssue = { line: number; raw: string; error: string };
export type ProgramScopeWarning = { line: number; raw: string; message: string };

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
export function programScopeDraft(mode: ProgramScopeMode, value: { text: string; inScope: string; outScope: string }): ProgramScopeDraft {
  if (mode === "one-box") {
    // The box carries its own headings; the server splits it exactly as the
    // preview did, so the text travels unchanged.
    return { text: value.text, in_scope: "", out_scope: "" };
  }
  return { text: "", in_scope: value.inScope, out_scope: value.outScope };
}

// programScopeSummary is the one-line description of a preview shown next to
// the box, so the operator does not have to count rows.
export function programScopeSummary(preview: ProgramScopePreview | undefined): {
  inScope: number;
  outOfScope: number;
  issues: number;
  warnings: number;
} {
  // A missing preview is the empty one: the box is drawn before the first
  // answer arrives, and an endpoint that answers 204 must not take the form
  // down with it.
  if (!preview) return { inScope: 0, outOfScope: 0, issues: 0, warnings: 0 };
  return {
    inScope: preview.in_scope_count,
    outOfScope: preview.out_scope_count,
    issues: preview.issues.length,
    warnings: preview.warnings.length,
  };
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
