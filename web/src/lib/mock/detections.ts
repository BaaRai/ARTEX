// Mock detection state (issue #91): one finding per state so NEXT_PUBLIC_MOCK=1 shows every badge and panel state.
//   f-1 full coverage (validated rules, a compiled variant nested under its Sigma parent, hostile markup in the text)
//   f-2 telemetry gap        f-3 running (stays running until stopped)
//   f-4 failed run           every other finding: no detection
// The real API's finding ids are numbers; the mock's finding ids are strings like "f-1", so the id of a finding is
// its position in the fixture list plus one.

import type {
  ActiveFindingDetection,
  DetectionCoverage,
  DetectionRule,
  DetectionSummary,
  FindingDetection,
} from "../types";

const runs: FindingDetection[] = [];
// The seeded running run stays running (so every viewer sees that state) until it is stopped; runs started from the
// UI finish by themselves.
const held = new Set<number>();
const rules: DetectionRule[] = [];
let runSeq = 0;
let ruleSeq = 0;

function iso(offsetMinutes: number): string {
  return new Date(Date.now() - offsetMinutes * 60_000).toISOString();
}

function addRun(finding: number, over: Partial<FindingDetection>): FindingDetection {
  const run: FindingDetection = {
    id: ++runSeq,
    finding_id: finding,
    conversation_id: null,
    path: "engine",
    trigger_kind: "manual",
    status: "completed",
    phase: "validate",
    outcome: "",
    end_code: "",
    notes: "",
    summary: "",
    error: "",
    created_at: iso(30),
    started_at: iso(29),
    finished_at: iso(25),
    ...over,
  };
  runs.unshift(run);
  return run;
}

function addRule(run: FindingDetection, over: Partial<DetectionRule>): DetectionRule {
  const rule: DetectionRule = {
    id: ++ruleSeq,
    detection_id: run.id,
    finding_id: run.finding_id,
    parent_id: null,
    stage: "attempt",
    format: "sigma",
    data_source: "http_access",
    technology: "nginx",
    attack_techniques: ["T1190"],
    title: "",
    body: "",
    coverage: "",
    validation: "unvalidated",
    positive_hits: null,
    baseline_hits: null,
    created_at: run.finished_at ?? run.created_at,
    ...over,
  };
  rules.push(rule);
  return rule;
}

const sigmaSqli = `title: SQL injection error probe against the search endpoint
status: experimental
logsource:
  category: webserver
detection:
  selection:
    cs-uri-query|contains:
      - "CONVERT(int,"
      - "@@version"
  condition: selection
level: high`;

const kqlSqli = `W3CIISLog
| where csUriStem == "/search"
| where csUriQuery has_any ("CONVERT(int,", "@@version")
| project TimeGenerated, cIP, csUriQuery, scStatus`;

export function seedMockDetections() {
  const r1 = addRun(1, {
    outcome: "validated",
    summary: "Three rules written and validated against the attack window; one compiled variant.",
    created_at: iso(120),
    started_at: iso(119),
    finished_at: iso(110),
  });
  const s1 = addRule(r1, {
    title: "SQL injection error probe against the search endpoint",
    body: sigmaSqli,
    coverage:
      "Matches the CONVERT/@@version error probes of the q parameter; does not cover blind or time-based variants.",
    validation: "validated",
    positive_hits: 7,
    baseline_hits: 0,
  });
  addRule(r1, {
    parent_id: s1.id,
    format: "kql",
    data_source: "http_access",
    title: "KQL compile of the search endpoint rule",
    body: kqlSqli,
    validation: "unvalidated", // a variant is never validated (issue 96); only its Sigma parent is
    positive_hits: null,
    baseline_hits: null,
  });
  addRule(r1, {
    stage: "success",
    title: "Database version echoed in a search response <img src=x onerror=alert(1)>",
    body: `title: MSSQL version string in a search response\nlogsource:\n  category: webserver\ndetection:\n  selection:\n    cs-uri-stem: /search\n    sc-status: 500\n  condition: selection\n# ${"long line ".repeat(30)}\n${Array.from({ length: 14 }, (_, i) => `# padding ${i + 1}`).join("\n")}`,
    coverage: "Error responses of the endpoint. **Not** Markdown: shown as written.",
    validation: "validated",
    positive_hits: 3,
    baseline_hits: 1,
  });
  addRule(r1, {
    parent_id: s1.id,
    format: "suricata",
    data_source: "network",
    technology: "",
    attack_techniques: [],
    title: "Native variant: scripted probing cadence",
    body: 'alert http any any -> any any (msg:"sqlmap-like cadence"; flow:to_server; threshold:type both, track by_src, count 20, seconds 10; sid:9000001; rev:1;)',
    validation: "unvalidated",
  });

  const r2 = addRun(2, {
    outcome: "telemetry_gap",
    summary: "The attack happened, but no log source of the lab saw it.",
    created_at: iso(90),
    started_at: iso(89),
    finished_at: iso(80),
  });
  addRule(r2, {
    stage: "attempt",
    data_source: "waf",
    technology: "Azure Front Door",
    title: "Path traversal in the file download parameter",
    body: "title: Path traversal in download\nlogsource:\n  category: waf\ndetection:\n  selection:\n    requestUri|contains: '../'\n  condition: selection",
    coverage: "No WAF log reached the workspace in the attack window.",
    validation: "telemetry_gap",
    positive_hits: 0,
    baseline_hits: 0,
  });

  const running = addRun(3, {
    status: "running",
    phase: "generate",
    created_at: iso(1),
    started_at: iso(1),
    finished_at: null,
  });
  held.add(running.id);

  addRun(4, {
    status: "failed",
    outcome: "",
    end_code: "model_error",
    error: "The model call failed; start a new run.",
    created_at: iso(200),
    started_at: iso(199),
    finished_at: iso(198),
  });
}

// A run started from the UI finishes by itself, with one validated rule, a few seconds after it started.
export function advanceMockDetections() {
  for (const run of runs) {
    if (run.status !== "running" && run.status !== "pending") continue;
    if (held.has(run.id)) continue;
    const age = Date.now() - Date.parse(run.created_at);
    if (age < 2500) continue;
    if (run.status === "pending") {
      run.status = "running";
      run.started_at = new Date().toISOString();
      continue;
    }
    if (age < 9000) continue;
    run.status = "completed";
    run.phase = "validate";
    run.outcome = "validated";
    run.summary = "Demo run: one rule written and validated. No telemetry was queried.";
    run.finished_at = new Date().toISOString();
    addRule(run, {
      title: "Demo rule",
      body: sigmaSqli,
      coverage: "Generated by the demo; nothing was validated against real telemetry.",
      validation: "validated",
      positive_hits: 1,
      baseline_hits: 0,
    });
  }
}

export function mockDetectionRuns(finding: number): FindingDetection[] {
  return structuredClone(runs.filter((r) => r.finding_id === finding));
}

// The rules of the latest run of the finding that has rules (as the real route answers).
export function mockDetectionRules(finding: number): DetectionRule[] {
  const own = rules.filter((r) => r.finding_id === finding);
  if (own.length === 0) return [];
  const latest = Math.max(...own.map((r) => r.detection_id));
  return structuredClone(own.filter((r) => r.detection_id === latest));
}

export function mockDetectionSummary(finding: number): DetectionSummary | undefined {
  const run = runs.find((r) => r.finding_id === finding); // newest first
  if (!run) return undefined;
  const own = rules.filter((r) => r.detection_id === run.id);
  return {
    status: run.status,
    outcome: run.outcome,
    rules_total: own.length,
    validated: own.filter((r) => r.validation === "validated").length,
    telemetry_gap: own.filter((r) => r.validation === "telemetry_gap").length,
    last_run_at: run.finished_at ?? run.started_at ?? run.created_at,
  };
}

// The same states as the server's detection filter.
export function mockDetectionMatches(finding: number, filter: string | null): boolean {
  if (!filter || filter === "all") return true;
  const s = mockDetectionSummary(finding);
  switch (filter) {
    case "none":
      return !s;
    case "running":
      return s?.status === "pending" || s?.status === "running";
    case "failed":
      return s?.status === "failed" || s?.status === "stopped";
    case "gap":
      return (s?.telemetry_gap ?? 0) > 0;
    case "validated":
      return (s?.validated ?? 0) > 0;
    default:
      return true;
  }
}

export function mockActiveDetections(idOf: (n: number) => string): ActiveFindingDetection[] {
  return runs
    .filter((r) => r.status === "pending" || r.status === "running")
    .map((r) => ({
      id: r.id,
      // The mock's finding ids are strings; the client only turns this into a string key.
      finding_id: idOf(r.finding_id) as unknown as number,
      status: r.status as "pending" | "running",
      phase: r.phase,
      path: r.path,
      conversation_id: r.conversation_id,
      created_at: r.created_at,
      started_at: r.started_at,
    }));
}

export function mockStartDetection(finding: number, notes: string): FindingDetection {
  const active = runs.find((r) => r.finding_id === finding && (r.status === "pending" || r.status === "running"));
  if (active) return structuredClone(active);
  const run = addRun(finding, {
    status: "pending",
    phase: "generate",
    notes,
    created_at: new Date().toISOString(),
    started_at: null,
    finished_at: null,
  });
  return structuredClone(run);
}

export function mockStopDetection(id: number): boolean {
  const run = runs.find((r) => r.id === id);
  if (!run || (run.status !== "pending" && run.status !== "running")) return false;
  run.status = "stopped";
  run.error = "Demo run stopped";
  run.finished_at = new Date().toISOString();
  return true;
}

export function mockDetectionCoverage(findingNumbers: number[]): DetectionCoverage {
  const c: DetectionCoverage = {
    findings_total: findingNumbers.length,
    with_detection: 0,
    with_validated: 0,
    telemetry_gaps: 0,
    running: 0,
    rules_total: 0,
    validated_rules: 0,
    telemetry_gap_rules: 0,
  };
  for (const n of findingNumbers) {
    const s = mockDetectionSummary(n);
    if (!s) continue;
    c.with_detection++;
    if (s.validated > 0) c.with_validated++;
    if (s.telemetry_gap > 0) c.telemetry_gaps++;
    if (s.status === "pending" || s.status === "running") c.running++;
    c.rules_total += s.rules_total;
    c.validated_rules += s.validated;
    c.telemetry_gap_rules += s.telemetry_gap;
  }
  return c;
}

seedMockDetections();
