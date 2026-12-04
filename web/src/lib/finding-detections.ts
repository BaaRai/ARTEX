// Pure helpers of the Detections UI (issue #91). Kept free of `@/` alias imports so `node --test` can load this
// file directly. Everything a rule carries (title, body, coverage, techniques) is model output derived from target
// data: these helpers only compute labels and structure, the components render the text as plain text.

export type DetectionBadgeVariant = "default" | "secondary" | "destructive" | "outline";

export interface DetectionSummaryLike {
  status: string;
  outcome: string;
  rules_total: number;
  validated: number;
  telemetry_gap: number;
}

export interface DetectionBadgeInfo {
  state: "none" | "running" | "failed" | "validated" | "telemetry_gap" | "no_rules" | "unvalidated";
  label: string;
  variant: DetectionBadgeVariant;
}

// The state of a finding's latest run: none / running / N validated / telemetry gap / failed (the latest run
// supersedes earlier ones). A run that ended without a validated rule and without a gap is "Unvalidated".
export function detectionBadge(summary: DetectionSummaryLike | null | undefined): DetectionBadgeInfo {
  if (!summary) return { state: "none", label: "None", variant: "outline" };
  if (summary.status === "pending" || summary.status === "running") {
    return { state: "running", label: "Running", variant: "secondary" };
  }
  if (summary.status === "failed") return { state: "failed", label: "Failed", variant: "destructive" };
  if (summary.status === "stopped") return { state: "failed", label: "Stopped", variant: "destructive" };
  if (summary.validated > 0) {
    return { state: "validated", label: `${summary.validated} validated`, variant: "default" };
  }
  if (summary.telemetry_gap > 0 || summary.outcome === "telemetry_gap") {
    return { state: "telemetry_gap", label: "Telemetry gap", variant: "secondary" };
  }
  if (summary.outcome === "no_rules" || summary.rules_total === 0) {
    return { state: "no_rules", label: "No rules", variant: "outline" };
  }
  return { state: "unvalidated", label: "Unvalidated", variant: "outline" };
}

export interface RuleLike {
  id: number;
  parent_id: number | null;
}

export interface RuleNode<T extends RuleLike> {
  rule: T;
  children: T[];
}

// Compiled variants are nested under their Sigma parent. A rule whose parent is not in the list (it cannot happen
// in one run, but a list is never trusted to be whole) is shown at the top level rather than dropped, so no rule
// is ever hidden. Order of the input is kept.
export function nestRules<T extends RuleLike>(rules: T[]): RuleNode<T>[] {
  const ids = new Set(rules.map((r) => r.id));
  const kids = new Map<number, T[]>();
  for (const r of rules) {
    if (r.parent_id != null && r.parent_id !== r.id && ids.has(r.parent_id)) {
      const list = kids.get(r.parent_id) ?? [];
      list.push(r);
      kids.set(r.parent_id, list);
    }
  }
  const nested = new Set<number>();
  for (const list of kids.values()) for (const r of list) nested.add(r.id);
  return rules.filter((r) => !nested.has(r.id)).map((r) => ({ rule: r, children: kids.get(r.id) ?? [] }));
}

export const DETECTION_FILTERS = ["all", "none", "running", "failed", "gap", "validated"] as const;
export type DetectionFilterValue = (typeof DETECTION_FILTERS)[number];

export const detectionFilterLabels: Record<DetectionFilterValue, string> = {
  all: "All detection states",
  none: "No detection",
  running: "Detection running",
  failed: "Detection failed",
  gap: "Telemetry gap",
  validated: "Has validated rules",
};

export function parseDetectionFilter(v: unknown): DetectionFilterValue {
  return typeof v === "string" && (DETECTION_FILTERS as readonly string[]).includes(v)
    ? (v as DetectionFilterValue)
    : "all";
}

// A stable string of the active runs, used as an effect dependency: when a run starts or ends the lists reload.
export function activeDetectionFingerprint(items: { id: number; status: string }[]): string {
  return items
    .map((i) => `${i.id}:${i.status}`)
    .sort()
    .join(",");
}

export const ruleValidationLabels: Record<string, string> = {
  unvalidated: "Unvalidated",
  validated: "Validated",
  noisy: "Noisy",
  no_hit: "No hit",
  telemetry_gap: "Telemetry gap",
  syntax_error: "Syntax error",
  inconclusive: "Inconclusive",
};

export const ruleStageLabels: Record<string, string> = {
  attempt: "Attempt",
  success: "Success",
  post_exploitation: "Post-exploitation",
  agent_behavior: "Agent behaviour",
};

export const ruleFormatLabels: Record<string, string> = {
  sigma: "Sigma",
  kql: "KQL",
  suricata: "Suricata",
  waf_imperva: "WAF (Imperva)",
  waf_f5: "WAF (F5)",
  yara: "YARA",
};

// A native variant (issue 96) hangs under its Sigma rule and is never validated: views say so next to the rule.
export function isNativeVariant(rule: { parent_id: number | null; format: string }): boolean {
  return rule.parent_id != null && rule.format !== "sigma";
}

// "attack N / baseline M" for a validated rule; null hits mean the rule was not run in that window.
export function hitsLabel(positive: number | null | undefined, baseline: number | null | undefined): string {
  const f = (n: number | null | undefined) => (n == null ? "n/a" : String(n));
  return `attack ${f(positive)} / baseline ${f(baseline)}`;
}

// Bodies longer than this start collapsed behind a "Show" toggle; the copy button always copies the whole text.
export const RULE_BODY_PREVIEW_LINES = 12;
