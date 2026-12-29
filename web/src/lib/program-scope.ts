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

// programScopeSelectionApplies reports whether a saved-program selection still
// belongs to the options on screen. A program is saved under one company, so
// after a company switch the previous id names a program this page must not act
// on: the delete button would otherwise send another company's program id.
export function programScopeSelectionApplies(programIDs: number[], selected: number): boolean {
  if (selected <= 0) return false;
  return programIDs.includes(selected);
}

export const MAX_PROGRAM_SCOPE_LINES = 500;
export const MAX_PROGRAM_SCOPE_LINE_LENGTH = 1024;
// The server caps each pasted box (db/program_scope.go: MaxProgramScopeTextBytes).
export const MAX_PROGRAM_SCOPE_TEXT_BYTES = 64 << 10;

// The server measures a line and a box in bytes, so the preview does too: a line
// of 1,024 two-byte characters is 2,048 bytes to the server, not 1,024.
function scopeBytes(value: string): number {
  return new TextEncoder().encode(value).length;
}

// The server compares a host with the public suffix list (RootDomain). The demo
// preview has no list to read, so it knows the common two-label suffixes and
// treats everything else by label count. A real install always takes the
// server's answer; this only keeps the demo table from contradicting it on the
// usual cases.
const TWO_LABEL_PUBLIC_SUFFIXES = new Set([
  "co.uk",
  "org.uk",
  "ac.uk",
  "gov.uk",
  "me.uk",
  "ltd.uk",
  "plc.uk",
  "net.uk",
  "com.au",
  "net.au",
  "org.au",
  "edu.au",
  "gov.au",
  "id.au",
  "co.nz",
  "net.nz",
  "org.nz",
  "govt.nz",
  "co.jp",
  "or.jp",
  "ne.jp",
  "ac.jp",
  "go.jp",
  "co.in",
  "net.in",
  "org.in",
  "firm.in",
  "gen.in",
  "ind.in",
  "com.br",
  "net.br",
  "org.br",
  "gov.br",
  "com.mx",
  "com.ar",
  "com.co",
  "com.pe",
  "com.ve",
  "com.ec",
  "com.uy",
  "co.za",
  "org.za",
  "net.za",
  "gov.za",
  "com.sg",
  "com.my",
  "com.ph",
  "com.vn",
  "com.hk",
  "com.tw",
  "com.cn",
  "co.kr",
  "or.kr",
  "co.il",
  "org.il",
  "com.tr",
  "com.pl",
  "com.ua",
  "co.id",
  "or.id",
  "com.pk",
  "com.eg",
  "com.sa",
  "com.ng",
  "com.gh",
]);

function registrableDomain(host: string): string {
  const labels = host.split(".");
  if (labels.length <= 2) return host;
  const lastTwo = labels.slice(-2).join(".");
  if (TWO_LABEL_PUBLIC_SUFFIXES.has(lastTwo)) {
    return labels.slice(-3).join(".");
  }
  return lastTwo;
}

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
// which side a line belongs to. A line above the first heading belongs to no
// list; it is returned in unassigned, with its line number, so the preview can
// report it the way the server does instead of dropping it.
export function splitProgramScopeText(text: string): {
  inScope: string;
  outScope: string;
  found: boolean;
  unassigned: { line: number; raw: string }[];
} {
  const inLines: string[] = [];
  const outLines: string[] = [];
  const unassigned: { line: number; raw: string }[] = [];
  let current: ProgramScopeDirection | null = null;
  let found = false;
  text.split("\n").forEach((line, index) => {
    const heading = programScopeHeading(line);
    if (heading) {
      current = heading;
      found = true;
      return;
    }
    if (current === "in") {
      inLines.push(line);
      return;
    }
    if (current === "out") {
      outLines.push(line);
      return;
    }
    const cleaned = cleanProgramScopeLine(line);
    if (cleaned !== "") unassigned.push({ line: index + 1, raw: cleaned });
  });
  return { inScope: inLines.join("\n"), outScope: outLines.join("\n"), found, unassigned };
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
    : { inScope: value.in_scope, outScope: value.out_scope, found: true, unassigned: [] };
  const entries: ProgramScopeEntry[] = [];
  const issues: ProgramScopeIssue[] = [];
  const warnings: ProgramScopeWarning[] = [];
  const seen = new Map<string, number>();

  // The same refusal db/program_scope.go gives a line that sits above the first
  // heading: it belongs to neither list, and dropping it would scope the task by
  // less than the operator pasted.
  for (const line of split.unassigned) {
    issues.push({
      line: line.line,
      raw: line.raw,
      error:
        'line is above the first heading, so it belongs to neither list: move it under "In scope" or "Out of scope"',
    });
  }

  // A whole-list problem has no single line to point at: it carries line 0 and an
  // empty raw, which is what programScopeIssueText already treats as "no line".
  if (oneBox && !split.found) {
    // The server refuses a box with no heading rather than guessing which side a
    // line belongs to; the preview has to say the same instead of showing an
    // empty scope that looks valid.
    return {
      ...EMPTY_PROGRAM_SCOPE_PREVIEW,
      issues: [
        {
          line: 0,
          raw: "",
          error:
            'no "In scope" or "Out of scope" heading found: add the headings, or paste the two lists into separate boxes',
        },
      ],
    };
  }

  let collectedLines = 0;
  const collect = (text: string, direction: ProgramScopeDirection) => {
    if (scopeBytes(text) > MAX_PROGRAM_SCOPE_TEXT_BYTES) {
      issues.push({
        section: direction,
        line: 0,
        raw: "",
        error: `the ${direction} list is larger than ${MAX_PROGRAM_SCOPE_TEXT_BYTES} bytes`,
      });
      return;
    }
    text.split("\n").forEach((raw, index) => {
      const line = index + 1;
      const cleaned = cleanProgramScopeLine(raw);
      if (cleaned === "") return;
      if (programScopeHeading(raw)) return;
      if (scopeBytes(cleaned) > MAX_PROGRAM_SCOPE_LINE_LENGTH) {
        issues.push({
          section: direction,
          line,
          raw: cleaned.slice(0, 64),
          error: `line is longer than ${MAX_PROGRAM_SCOPE_LINE_LENGTH} bytes`,
        });
        return;
      }
      collectedLines += 1;
      if (collectedLines > MAX_PROGRAM_SCOPE_LINES) {
        issues.push({
          section: direction,
          line,
          raw: cleaned,
          error: `more than ${MAX_PROGRAM_SCOPE_LINES} lines in one import`,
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
  warnings.push(...programScopeConflicts(entries));
  return {
    entries,
    issues,
    warnings,
    in_scope_count: entries.filter((entry) => entry.direction === "in").length,
    out_scope_count: entries.filter((entry) => entry.direction === "out").length,
  };
}

// programScopeConflicts mirrors db/program_scope.go: the same target in both
// lists, and a block rule that excludes a host the other list puts in scope. The
// server reports these as warnings; the demo used to show none.
function programScopeConflicts(entries: ProgramScopeEntry[]): ProgramScopeWarning[] {
  const warnings: ProgramScopeWarning[] = [];
  const inScope = entries.filter((entry) => entry.direction === "in");
  const outScope = entries.filter((entry) => entry.direction === "out");
  const scopeDomain = (kind: string) => kind === "root_domain" || kind === "subdomain";
  const blockDomain = (kind: string) => kind === "domain_suffix" || kind === "exact_domain";
  const scopeAddress = (kind: string) => kind === "ip" || kind === "cidr";
  const blockAddress = (kind: string) => kind === "cidr" || kind === "exact_ip";
  const conflict = (inside: ProgramScopeEntry, out: ProgramScopeEntry) =>
    `line ${inside.line} puts ${inside.value} in scope and line ${out.line} blocks it`;
  for (const out of outScope) {
    for (const inside of inScope) {
      if (blockDomain(out.kind) && scopeDomain(inside.kind)) {
        const covered =
          inside.value === out.value || (out.kind === "domain_suffix" && inside.value.endsWith(`.${out.value}`));
        if (covered) warnings.push({ section: "out", line: out.line, raw: out.raw, message: conflict(inside, out) });
        continue;
      }
      if (!blockAddress(out.kind) || !scopeAddress(inside.kind)) continue;
      if (networkCovers(out.value, inside.value)) {
        warnings.push({ section: "out", line: out.line, raw: out.raw, message: conflict(inside, out) });
      }
    }
  }
  for (const inside of inScope) {
    if (inside.kind !== "subdomain") continue;
    const root = inScope.find(
      (other) => other.kind === "root_domain" && other.line !== inside.line && inside.value.endsWith(`.${other.value}`),
    );
    if (root) {
      warnings.push({
        section: "in",
        line: inside.line,
        raw: inside.raw,
        message: `already inside the root domain on line ${root.line}`,
      });
    }
  }
  return warnings;
}

// networkCovers reports whether a block rule covers a scope entry. IPv4 is
// compared as a number; IPv6 is compared on its masked prefix, so a bare address
// inside a range is still caught. It mirrors db/program_scope.go:programScopeConflict.
function networkCovers(blockValue: string, scopeValue: string): boolean {
  const [blockAddressPart, blockBits] = blockValue.split("/");
  const [scopeAddressPart] = scopeValue.split("/");
  if (ipVersion(blockAddressPart) === 4 && ipVersion(scopeAddressPart) === 4) {
    const toInt = (value: string) => value.split(".").reduce((total, octet) => (total << 8) + Number(octet), 0) >>> 0;
    const bits = blockBits === undefined ? 32 : Number(blockBits);
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return (toInt(scopeAddressPart) & mask) === (toInt(blockAddressPart) & mask);
  }
  return blockAddressPart === scopeAddressPart;
}

type MappedLine = { kind: string; value: string; note?: string } | { error: string };

function hostOf(value: string): { host: string; wildcard: boolean; path: string } | null {
  let rest = value.trim();
  // The scheme comes off first: "https://*.example.com/path" is a wildcard, and
  // reading "*." before the scheme left the asterisk in the hostname.
  const scheme = /^https?:\/\//i.exec(rest);
  if (scheme) rest = rest.slice(scheme[0].length);
  const wildcard = rest.startsWith("*.");
  if (wildcard) rest = rest.slice(2);
  const cut = rest.search(/[/?#]/);
  const host = (cut < 0 ? rest : rest.slice(0, cut)).split(":")[0].toLowerCase();
  const path = cut < 0 ? "" : rest.slice(cut);
  if (host === "" || !host.includes(".")) return null;
  return { host, wildcard, path };
}

// ipVersion reports 4 or 6 for a bare address and null otherwise. The regular
// expressions this replaced accepted 999.999.999.999 and rejected every IPv6
// address, so the demo disagreed with the server on both.
function ipVersion(value: string): 4 | 6 | null {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) {
    const octets = value.split(".").map(Number);
    return octets.every((octet) => octet >= 0 && octet <= 255) ? 4 : null;
  }
  if (!value.includes(":")) return null;
  try {
    // The URL parser validates a bracketed IPv6 literal for us.
    const url = new URL(`http://[${value}]/`);
    return url.hostname.includes(":") ? 6 : null;
  } catch {
    return null;
  }
}

// looksLikeAddress reports a line written as an address that is not one, such as
// 999.999.999.999. Reading it as a domain would put it in scope.
function looksLikeAddress(value: string): boolean {
  return /^[0-9.]+$/.test(value) && value.includes(".");
}

// parseScopeNetwork mirrors db/company_scope.go: the address has to be a real one
// and the prefix may not be broader than the server allows (/16 for IPv4, /32 for
// IPv6).
function parseScopeNetwork(value: string): { error: string } | { kind: "ip" | "cidr"; value: string } | null {
  const slash = value.lastIndexOf("/");
  if (slash > 0 && /^\d+$/.test(value.slice(slash + 1))) {
    const address = value.slice(0, slash);
    const prefix = Number(value.slice(slash + 1));
    const version = ipVersion(address);
    if (version === null) return null;
    if (version === 4 && prefix < 16) {
      return { error: `network too broad (IPv4 requires >= /16): ${value}` };
    }
    if (version === 6 && prefix < 32) {
      return { error: `network too broad (IPv6 requires >= /32): ${value}` };
    }
    if ((version === 4 && prefix > 32) || (version === 6 && prefix > 128)) {
      return { error: `not a valid CIDR network: ${value}` };
    }
    return { kind: "cidr", value };
  }
  const version = ipVersion(value);
  if (version === 4) return { kind: "ip", value: `${value}/32` };
  if (version === 6) return { kind: "ip", value: `${value}/128` };
  return null;
}

function mapInScopeLine(line: string): MappedLine {
  const network = parseScopeNetwork(line);
  if (network) {
    if ("error" in network) return network;
    return { kind: network.kind, value: network.value };
  }
  if (looksLikeAddress(line)) {
    return { error: `not recognizable as a valid domain/IP/CIDR: ${line}` };
  }
  const host = hostOf(line);
  if (!host) return { error: `not recognizable as a valid domain/IP/CIDR: ${line}` };
  if (host.wildcard) {
    const root = registrableDomain(host.host);
    if (root !== host.host) {
      return { error: `a wildcard is only supported on a registrable domain such as *.example.com: ${line}` };
    }
    return { kind: "root_domain", value: root, note: "the domain and its subdomains" };
  }
  if (host.host === registrableDomain(host.host)) return { kind: "root_domain", value: host.host };
  return { kind: "subdomain", value: host.host };
}

function mapOutOfScopeLine(line: string): MappedLine {
  const network = parseScopeNetwork(line);
  if (network) {
    if ("error" in network) return network;
    return network.kind === "cidr"
      ? { kind: "cidr", value: network.value }
      : { kind: "exact_ip", value: network.value.replace(/\/(32|128)$/, "") };
  }
  if (!/^https?:\/\//i.test(line) && line.includes("/")) {
    return { error: `a URL out of scope needs its scheme, e.g. https://${line.replace(/^\/+/, "")}` };
  }
  const host = hostOf(line);
  if (!host) return { error: `not a domain, IP, CIDR or URL: ${line}` };
  if (host.path !== "" && host.path !== "/")
    return { kind: "exact_url", value: line, note: "this URL only, not the host" };
  // A wildcard blocks the host the program wrote and everything below it, not the
  // registrable domain above it (db/program_scope.go).
  if (host.wildcard || host.host === registrableDomain(host.host)) {
    return { kind: "domain_suffix", value: host.host, note: "the domain and its subdomains" };
  }
  return { kind: "exact_domain", value: host.host, note: "this host only" };
}
