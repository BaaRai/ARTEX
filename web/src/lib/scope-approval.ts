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
    case "cidr":
      return row.net ? { kind: row.kind, value: row.net } : null;
    default:
      // icp and keyword rows never open egress, so approving them would only hide the banner.
      return null;
  }
}

// TaskEgressGrants (db/task_scope_egress.go) folds kind=ip and kind=cidr into one cidr
// allowlist entry keyed on the net text. A historical approval bug stored the operator's
// host grant as kind=cidr while the agent row stayed kind=ip with the same /32 or /128
// net (see #1139, #1203). The banner keys were kind:value, so a cold load still listed
// the unapproved twin. Only identical host prefixes share that decision: IPv4 /32 and
// IPv6 /128 with matching net text. Wider nets (/24, IPv6 /32, /64, …) keep independent
// keys and never mask another host. An approval must be an unexpanded own-task row;
// approvals on another task never enter the set (same rule as before this change).
function isHostPrefixNet(net: string): boolean {
  const slash = net.lastIndexOf("/");
  if (slash <= 0 || slash === net.length - 1) return false;
  const addr = net.slice(0, slash);
  const bits = net.slice(slash + 1);
  // Family-aware: /32 is IPv4 only, /128 is IPv6 only. A bare endsWith("/32") would
  // wrongly treat documentation IPv6 2001:db8::/32 as a host.
  if (bits === "32") return addr.includes(".") && !addr.includes(":");
  if (bits === "128") return addr.includes(":");
  return false;
}

function addApprovedHostKeys(into: Set<string>, kind: TaskScopeRow["kind"], value: string): void {
  into.add(`${kind}:${value}`);
  if ((kind === "ip" || kind === "cidr") && isHostPrefixNet(value)) {
    into.add(`ip:${value}`);
    into.add(`cidr:${value}`);
  }
}

// Egress is granted only by an approved, unexpanded row of THIS task (db/task_scope_egress.go);
// an approved row inherited from a source task grants nothing, so it must not mask a pending
// own row. A key approved here still clears identical inherited rows from the list, including
// an ip↔cidr host-prefix twin that shares the same net once this task holds the grant.
export function pendingScopeApprovals(rows: TaskScopeRow[], taskId: string): ScopeApproval[] {
  const ownTaskID = Number(taskId);
  const approved = new Set<string>();
  for (const row of rows) {
    if (row.task_id !== ownTaskID || row.approved_by_operator !== true || row.expanded === true) continue;
    const target = scopeApprovalTarget(row);
    if (target) addApprovedHostKeys(approved, target.kind, target.value);
  }
  const seen = new Set<string>();
  const pending: ScopeApproval[] = [];
  for (const row of rows) {
    if (row.approved_by_operator === true) continue;
    const target = scopeApprovalTarget(row);
    if (!target) continue;
    const key = `${target.kind}:${target.value}`;
    if (approved.has(key) || seen.has(key)) continue;
    // Pending chips stay kind-exact: only an explicit own-task host approval aliases
    // ip↔cidr. Two unapproved twins remain two chips until one is approved.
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
