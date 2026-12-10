// Unapproved task scope rows: the worker's egress stays closed until an operator
// promotes each one through POST /api/tasks/{id}/scope.
import type { TaskScopeRow } from "@/lib/types";

export type ScopeApproval = {
  key: string;
  kind: TaskScopeRow["kind"];
  value: string;
  label: string;
  inherited: boolean;
};

// hostMask returns the bare address of a single-host CIDR: IPv4 /32 or IPv6 /128.
// A bare suffix check would also strip an IPv6 /32 network down to one address.
// The prefix length is numeric so equivalent spellings such as /032 and /0128
// (accepted by net.ParseCIDR) take the same path.
function hostMask(net: string): string | null {
  const match = /^(.+)\/(\d+)$/.exec(net.trim());
  if (!match) return null;
  const bits = Number(match[2]);
  const addr = match[1];
  // A valid address never contains whitespace. Reject it here instead of
  // letting canonicalHost trim an internal boundary such as "203.0.113.7 /32"
  // into an address the server would otherwise reject.
  if (/\s/.test(addr)) return null;
  if (bits === 32 && addr.includes(".") && !addr.includes(":")) return addr;
  if (bits === 128 && addr.includes(":")) return addr;
  return null;
}

// canonicalIPv4 returns the dotted form of a valid IPv4 address. Go's
// net.ParseIP rejects leading zeros, so they are rejected here too rather than
// writing a value the server would refuse.
function canonicalIPv4(addr: string): string | null {
  const parts = addr.split(".");
  if (parts.length !== 4) return null;
  const octets = parts.map((part) => (/^(0|[1-9]\d{0,2})$/.test(part) ? Number(part) : Number.NaN));
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return octets.join(".");
}

// parseIPv6 expands an IPv6 address (including a dotted IPv4 tail) into eight
// 16-bit groups, or returns null when the text is not a valid address.
function parseIPv6(addr: string): number[] | null {
  if (!addr.includes(":")) return null;
  const halves = addr.trim().toLowerCase().split("::");
  if (halves.length > 2) return null;
  const parseGroups = (text: string, allowIPv4: boolean): number[] | null => {
    if (text === "") return [];
    const out: number[] = [];
    const parts = text.split(":");
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      if (part.includes(".")) {
        // An embedded IPv4 address is only valid as the final 32 bits.
        if (!allowIPv4 || i !== parts.length - 1) return null;
        const v4 = canonicalIPv4(part);
        if (!v4) return null;
        const [a, b, c, d] = v4.split(".").map(Number);
        out.push((a << 8) | b, (c << 8) | d);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
        out.push(Number.parseInt(part, 16));
      }
    }
    return out;
  };
  if (halves.length === 1) {
    const groups = parseGroups(halves[0], true);
    return groups && groups.length === 8 ? groups : null;
  }
  const head = parseGroups(halves[0], false);
  const tail = parseGroups(halves[1], true);
  if (!head || !tail) return null;
  const missing = 8 - head.length - tail.length;
  if (missing < 1) return null;
  return [...head, ...Array<number>(missing).fill(0), ...tail];
}

// formatIPv6 writes the lowercase form PostgreSQL returns for a cidr: the
// longest run of zeros is compressed (RFC 5952) and an IPv4-mapped address is
// printed with a dotted tail (::ffff:a.b.c.d).
function formatIPv6(groups: number[]): string {
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  ) {
    const hi = groups[6];
    const lo = groups[7];
    return `::ffff:${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
  }
  const hex = groups.map((group) => group.toString(16));
  let bestStart = -1;
  let bestLength = 0;
  for (let i = 0; i < hex.length; ) {
    if (hex[i] !== "0") {
      i++;
      continue;
    }
    let end = i;
    while (end < hex.length && hex[end] === "0") end++;
    if (end - i > bestLength) {
      bestStart = i;
      bestLength = end - i;
    }
    i = end;
  }
  if (bestLength < 2) return hex.join(":");
  const left = hex.slice(0, bestStart).join(":");
  const right = hex.slice(bestStart + bestLength).join(":");
  if (left && right) return `${left}::${right}`;
  return left ? `${left}::` : `::${right}`;
}

// canonicalHost returns the canonical text of an IPv4 or IPv6 address, or null
// when it is not valid. PostgreSQL stores a cidr in this form, so comparing
// canonical text makes equivalent spellings (2001:0db8::1 and 2001:db8::1) the
// same host instead of two grants.
function canonicalHost(addr: string): string | null {
  const v = addr.trim();
  if (!v.includes(":")) return canonicalIPv4(v);
  const groups = parseIPv6(v);
  return groups ? formatIPv6(groups) : null;
}

// isIPv4Mapped reports whether an IPv6 address is in ::ffff:0:0/96. Go's
// net.IP.To4() is true for these, so db/task_scope.go's ipToHostCIDR appends
// /32 to the IPv6 spelling and PostgreSQL rejects the result as a host-bits
// CIDR. Keep the /128 spelling for these hosts.
function isIPv4Mapped(addr: string): boolean {
  const groups = parseIPv6(addr);
  if (!groups) return false;
  return groups.slice(0, 5).every((group) => group === 0) && groups[5] === 0xffff;
}

// hostTarget canonicalizes a single-host scope value. IPv4 /32 and ordinary
// IPv6 /128 approve as a bare ip, which promotes the agent's ip row. An
// IPv4-mapped IPv6 /128 keeps its cidr spelling because the server would build
// an invalid /32 from the bare address.
function hostTarget(net: string): { kind: TaskScopeRow["kind"]; value: string } | null {
  const bare = hostMask(net);
  if (!bare) return null;
  // Do not strip the mask from text that is not a valid address of the matching
  // family. Otherwise a malformed value such as 203.0.113.7:8080/128 becomes a
  // bare host that the server accepts after discarding the port, creating a
  // grant the direct API would have rejected.
  const host = canonicalHost(bare);
  if (!host) return null;
  if (isIPv4Mapped(host)) return { kind: "cidr", value: `${host}/128` };
  return { kind: "ip", value: host };
}

// Only kinds the worker's egress allowlist reads (company, domain, ip/cidr) return a
// target; approving an icp or keyword row would hide the banner without opening egress.
export function scopeApprovalTarget(row: TaskScopeRow): { kind: TaskScopeRow["kind"]; value: string } | null {
  switch (row.kind) {
    case "company":
      return (row.company_id ?? 0) > 0 ? { kind: row.kind, value: String(row.company_id) } : null;
    case "root_domain":
    case "subdomain":
      return row.domain ? { kind: row.kind, value: row.domain } : null;
    case "ip":
      // An ip row stores a host network (a.b.c.d/32, v6/128). Approve it in the
      // canonical form so an ip/cidr twin is not granted twice.
      return row.net ? (hostTarget(row.net) ?? { kind: row.kind, value: row.net }) : null;
    case "cidr":
      // A host cidr and the matching ip row are the same grant; a wider network
      // keeps its cidr spelling.
      return row.net ? (hostTarget(row.net) ?? { kind: row.kind, value: row.net }) : null;
    default:
      // icp and keyword rows never open egress, so approving them would only hide the banner.
      return null;
  }
}

// scopeAddTarget applies the same host canonicalization to a scope value typed in
// Overview, so a manual add and a banner approval update one row instead of two.
// A bare IPv4-mapped IPv6 address is left as typed: storing it as a mapped /128
// grant would not match the gate's unmapped IPv4 target (a pre-existing gap in
// intercept/scopeGrantCover), so it keeps failing the way it did before.
export function scopeAddTarget(
  kind: TaskScopeRow["kind"],
  value: string,
  rows: TaskScopeRow[] = [],
  taskId?: string,
): { kind: TaskScopeRow["kind"]; value: string } {
  if (kind !== "ip" && kind !== "cidr") return { kind, value };
  const v = value.trim();
  const target = valueHostTarget(v);
  if (!target) return { kind, value: v };
  if (target.kind === "ip") {
    // The server conflict key includes kind, so writing the canonical ip next to
    // an approved cidr /32 would create a second grant. Reuse that approved row.
    const existing = equivalentApprovedHostRow(rows, taskId, `ip:${target.value}`);
    const form = existing ? scopeRowTarget(existing) : null;
    if (form) return form;
  }
  return target;
}

// valueHostTarget is the canonical target of a scope value typed by hand. A bare
// address is treated as its host prefix; a wider network returns null.
function valueHostTarget(value: string): { kind: TaskScopeRow["kind"]; value: string } | null {
  if (value.includes("/")) return hostTarget(value);
  if (value.includes(":")) return isIPv4Mapped(value) ? null : hostTarget(`${value}/128`);
  return value.includes(".") ? hostTarget(`${value}/32`) : null;
}

// scopeRowTarget returns the POST form that updates an existing row in place.
// The server derives the stored kind from the mask, so the form must keep the
// row's kind: an ip row takes a bare address, a cidr row the net with its mask.
function scopeRowTarget(row: TaskScopeRow): { kind: TaskScopeRow["kind"]; value: string } | null {
  const net = (row.net ?? "").trim();
  if (!net) return null;
  if (row.kind === "cidr") return { kind: "cidr", value: net };
  if (row.kind === "ip") return { kind: "ip", value: hostMask(net) ?? net };
  return null;
}

// equivalentApprovedHostRow finds an approved, unexpanded own-task grant for the
// same host, so a manual add updates that row instead of creating an ip/cidr twin.
// A pending or expanded row is not a grant: reusing one from stale Overview state
// (for example after the banner approved the host as a bare ip) would promote it
// next to the new grant and create a second one.
function equivalentApprovedHostRow(rows: TaskScopeRow[], taskId: string | undefined, key: string): TaskScopeRow | null {
  for (const row of rows) {
    if (taskId !== undefined && String(row.task_id) !== taskId) continue;
    if (row.kind !== "ip" && row.kind !== "cidr") continue;
    if (row.approved_by_operator !== true || row.expanded === true) continue;
    const host = hostTarget((row.net ?? "").trim());
    if (host !== null && `${host.kind}:${host.value}` === key) return row;
  }
  return null;
}

// Egress is granted only by an approved, unexpanded row of THIS task (db/task_scope_egress.go);
// an approved row inherited from a source task grants nothing, so it must not mask a pending
// own row. A key approved here still clears identical inherited rows from the list.
export function pendingScopeApprovals(rows: TaskScopeRow[], taskId: string): ScopeApproval[] {
  const ownTaskID = Number(taskId);
  const approved = new Set<string>();
  for (const row of rows) {
    if (row.task_id !== ownTaskID || row.approved_by_operator !== true || row.expanded === true) continue;
    const target = scopeApprovalTarget(row);
    if (target) approved.add(`${target.kind}:${target.value}`);
  }
  const seen = new Set<string>();
  const pending: ScopeApproval[] = [];
  for (const row of rows) {
    if (row.approved_by_operator === true) continue;
    const target = scopeApprovalTarget(row);
    if (!target) continue;
    const key = `${target.kind}:${target.value}`;
    if (approved.has(key) || seen.has(key)) continue;
    seen.add(key);
    pending.push({
      key,
      kind: target.kind,
      value: target.value,
      label: [row.domain, row.net, row.value, row.company_name].find(Boolean) ?? target.value,
      inherited: row.task_id !== ownTaskID,
    });
  }
  return pending;
}
