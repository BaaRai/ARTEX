export interface AccessAuditEvent {
  id: number;
  observed_at: string;
  source: string;
  outcome: string;
  url: string;
  host: string;
  method?: string;
  status?: number;
  task_id?: string;
  conversation_id?: number;
  agent?: string;
  run_id?: string;
  tool_use_id?: string;
  tool?: string;
  request_id?: string;
}
export interface AccessAuditPage {
  events: AccessAuditEvent[];
  next: number;
  from: string;
  to: string;
  coverage: "partial";
  shell_coverage: "docker_proxy" | "docker_egress_not_indexed" | "local_proxy" | "unavailable";
  docker_collector?: { state: string; last_sync_at: string };
  import_gaps: number;
  retention_days: number;
  max_events: number;
  write_failures_since_start: number;
  process_started_at: string;
}

export function accessAuditQuery(filters: {
  from: string;
  to: string;
  url: string;
  host: string;
  task: string;
  source: string;
}): string | null {
  const from = new Date(filters.from);
  const to = new Date(filters.to);
  const interval = to.getTime() - from.getTime();
  if (!Number.isFinite(interval) || interval <= 0 || interval > 31 * 86400000) return null;
  return new URLSearchParams({
    ...filters,
    source: filters.source === "all" ? "" : filters.source,
    from: from.toISOString(),
    to: to.toISOString(),
    limit: "100",
  }).toString();
}

export function nextAccessAuditQuery(query: string, before: number): string {
  const params = new URLSearchParams(query);
  params.set("before", String(before));
  return params.toString();
}
