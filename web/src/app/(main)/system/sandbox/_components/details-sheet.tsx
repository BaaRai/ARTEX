"use client";

import * as React from "react";

import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { t } from "@/i18n";
import { formatDurationMs } from "@/lib/format";
import {
  type ComponentModel,
  egressRows,
  filterEgress,
  groupDestinations,
  idleRemaining,
  lastActivityAt,
  type TaskModel,
  type TopologyModel,
} from "@/lib/sandbox-topology";
import { cn } from "@/lib/utils";

import {
  DecisionMark,
  DestinationList,
  formatCountdown,
  HealthBadge,
  RelativeTime,
  ScalingBadge,
  ScopeChips,
  StatusDot,
  stateLabel,
  TaskStatusBadge,
  toneText,
  unitWords,
} from "./shared";
import type { Selection } from "./topology-graph";

function Section({
  title,
  highlight = false,
  children,
}: {
  title: string;
  highlight?: boolean;
  children: React.ReactNode;
}) {
  return (
    <section className={cn("rounded-lg border p-3", highlight && "border-ring ring-1 ring-ring/40")}>
      <h3 className="mb-2 font-medium text-sm">{title}</h3>
      {children}
    </section>
  );
}

function Row({ label, children, mono = false }: { label: string; children: React.ReactNode; mono?: boolean }) {
  return (
    <div className="flex items-baseline justify-between gap-3 py-0.5 text-xs">
      <dt className="shrink-0 text-muted-foreground">{label}</dt>
      <dd className={cn("min-w-0 break-all text-right text-foreground", mono && "font-mono")}>{children}</dd>
    </div>
  );
}

function PodFacts({ c, ghost, docker }: { c: ComponentModel; ghost: boolean; docker: boolean }) {
  return (
    <dl>
      <Row label={unitWords(docker).one} mono>
        {c.name || "–"}
      </Row>
      <Row label={t("State")}>
        <span className={cn("inline-flex items-center gap-1.5", toneText[c.tone])}>
          <StatusDot tone={c.tone} />
          {stateLabel(c, ghost)}
        </span>
      </Row>
      {c.tone !== "missing" && <Row label={t("Ready")}>{c.ready ? t("Yes") : t("No")}</Row>}
      {c.ageMs !== null && <Row label={t("Age")}>{formatDurationMs(c.ageMs)}</Row>}
      {c.node && (
        <Row label={t("Node")} mono>
          {c.node}
        </Row>
      )}
      {c.ip && (
        <Row label={t("IP")} mono>
          {c.ip}
        </Row>
      )}
    </dl>
  );
}

function TaskDetails({
  task,
  focus,
  elapsedMs,
  refMs,
  docker,
  scales,
}: {
  docker: boolean;
  /** The backend scales sandboxes: only then are scaling facts worth a row. */
  scales: boolean;
  task: TaskModel;
  focus: Selection["kind"];
  elapsedMs: number;
  refMs: number;
}) {
  const remaining = idleRemaining(task, elapsedMs);
  const now = refMs + elapsedMs;
  const destinations = React.useMemo(() => groupDestinations(egressRows([task])), [task]);
  const activity = lastActivityAt(task, refMs);
  return (
    <>
      <Section title={scales ? t("Scaling") : t("Sandbox")} highlight={focus === "task"}>
        <dl>
          <Row label={t("Sandbox")}>
            <HealthBadge health={task.health} />
          </Row>
          {task.scaling.state !== "unknown" && task.scaling.state !== task.health && (
            <Row label={t("Scaling state")}>
              <ScalingBadge state={task.scaling.state} />
            </Row>
          )}
          {scales && <Row label={t("Commands running")}>{task.scaling.inFlight}</Row>}
          {activity !== null && (
            <Row label={t("Last activity")}>
              <RelativeTime at={activity} now={now} />
            </Row>
          )}
          {remaining !== null && <Row label={t("Scales to zero in")}>{formatCountdown(remaining)}</Row>}
          {!task.tracked && <Row label={t("Runner")}>{t("Not tracked by the runner")}</Row>}
        </dl>
      </Section>
      <Section title={t("Worker")} highlight={focus === "worker"}>
        <PodFacts c={task.worker} ghost={task.ghost} docker={docker} />
      </Section>
      <Section title={t("Egress proxy")} highlight={focus === "proxy"}>
        <PodFacts c={task.proxy} ghost={task.ghost} docker={docker} />
        <dl>
          {task.proxyAddr && (
            <Row label={docker ? t("Proxy address") : t("Service address")} mono>
              {task.proxyAddr}
            </Row>
          )}
        </dl>
      </Section>
      <Section title={t("Allowed scope")}>
        <div className="text-xs">
          <ScopeChips task={task} />
        </div>
        {task.scope.state === "unknown" && (
          <p className="mt-1.5 text-muted-foreground text-xs">
            {t("The runner reports the scope of a running egress proxy. This sandbox has none right now.")}
          </p>
        )}
        {task.scope.stale && (
          <p className="mt-1.5 text-muted-foreground text-xs">
            {t("Last applied scope; no proxy is running to enforce it now.")}
          </p>
        )}
        {task.scope.hash && (
          <dl className="mt-2">
            <Row label={t("Scope hash")} mono>
              {task.scope.hash}
            </Row>
          </dl>
        )}
      </Section>
      {(task.policies.length > 0 || task.network) && (
        <Section title={t("Network isolation")}>
          <dl>
            {task.policies.map((p) => (
              <Row key={p} label={t("NetworkPolicy")} mono>
                {p}
              </Row>
            ))}
            {task.network && (
              <Row label={t("Network")} mono>
                {task.network}
              </Row>
            )}
          </dl>
        </Section>
      )}
      <Section title={t("Egress decisions")}>
        <p className="mb-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs tabular-nums">
          <span className="inline-flex items-center gap-1">
            <DecisionMark allowed label={false} />
            {t("{count} allowed", { count: task.egress.allow })}
          </span>
          <span className="inline-flex items-center gap-1">
            <DecisionMark allowed={false} label={false} />
            {t("{count} denied", { count: task.egress.deny })}
          </span>
          {task.egress.truncated && (
            <span className="text-muted-foreground">{t("counted over the most recent log tail")}</span>
          )}
        </p>
        {destinations.length === 0 ? (
          <p className="text-muted-foreground text-xs">
            {task.egress.available ? t("No connections recorded yet") : t("No egress log for this task yet")}
          </p>
        ) : (
          <DestinationList destinations={destinations} now={now} />
        )}
      </Section>
    </>
  );
}

function ControlPlane({ model, focus }: { model: TopologyModel; focus: Selection["kind"] }) {
  const s = model.scaling;
  return (
    <>
      <Section title={t("Panel")} highlight={focus === "panel"}>
        <p className="text-muted-foreground text-xs">
          {t("API, UI and database. Holds no cluster credentials.")}{" "}
          {t("It reaches the sandbox only through the runner API.")}
        </p>
      </Section>
      <Section title={t("Runner")} highlight={focus === "runner"}>
        <dl>
          <Row label={t("State")}>
            <span className={cn("inline-flex items-center gap-1.5", toneText[model.runner.tone])}>
              <StatusDot tone={model.runner.tone} />
              {model.runner.tone === "ok" ? t("Healthy") : t("Unavailable")}
            </span>
          </Row>
          {model.backend && <Row label={t("Backend")}>{model.backend}</Row>}
          {model.namespace && (
            <Row label={t("Namespace")} mono>
              {model.namespace}
            </Row>
          )}
          {model.runner.version && (
            <Row label={t("Version")} mono>
              {model.runner.version}
            </Row>
          )}
          <Row label={model.docker ? t("Sandboxes with containers") : t("Sandboxes with pods")}>
            {model.runner.workers}
          </Row>
          {s.supported && (
            <>
              <Row label={t("Idle timeout")}>
                {s.idleTimeoutMs > 0 ? formatDurationMs(s.idleTimeoutMs) : t("never scales down")}
              </Row>
              <Row label={t("Capacity cap")}>{s.capacity.max ?? t("no cap")}</Row>
              <Row label={t("Queue timeout")}>{formatDurationMs(s.queueTimeoutMs)}</Row>
            </>
          )}
        </dl>
      </Section>
    </>
  );
}

function EgressSink({ model, allowed, now }: { model: TopologyModel; allowed: boolean; now: number }) {
  const destinations = React.useMemo(
    () => groupDestinations(filterEgress(egressRows(model.tasks), { decision: allowed ? "allow" : "deny" })),
    [model.tasks, allowed],
  );
  return (
    <Section title={allowed ? t("Allowed connections") : t("Refused connections")}>
      <p className="mb-2 text-muted-foreground text-xs">
        {allowed
          ? t("Connections the egress proxies let through because the destination is in the task's scope.")
          : t("Connections the egress proxies refused: out of scope, or a private or metadata address.")}
      </p>
      {destinations.length === 0 ? (
        <p className="text-muted-foreground text-xs">{t("No connections recorded yet")}</p>
      ) : (
        <DestinationList destinations={destinations} now={now} showTasks />
      )}
    </Section>
  );
}

function titleOf(sel: Selection, task: TaskModel | undefined): { title: string; description: string } {
  if (task) {
    return {
      title: `${t("Task #{id}", { id: task.id })}${task.name ? ` · ${task.name}` : ""}`,
      description: t("Worker, egress proxy, scope and recent egress of this task's sandbox"),
    };
  }
  if (sel.kind === "internet") return { title: t("Internet"), description: t("Allowed egress across every sandbox") };
  if (sel.kind === "blocked") return { title: t("Blocked"), description: t("Refused egress across every sandbox") };
  return { title: t("Control plane"), description: t("The panel and the sandbox runner") };
}

/** Details of the clicked node. It reads the live model, so it keeps updating while open. */
export function DetailsSheet({
  selection,
  model,
  elapsedMs,
  opener,
  onClose,
}: {
  selection: Selection | null;
  model: TopologyModel;
  elapsedMs: number;
  /** What had the focus when the drawer was opened; it gets the focus back on close. */
  opener: React.RefObject<HTMLElement | null>;
  onClose: () => void;
}) {
  const task = selection?.taskId ? model.tasks.find((x) => x.id === selection.taskId) : undefined;
  const head = selection ? titleOf(selection, task) : { title: "", description: "" };
  const gone = !!selection?.taskId && !task;
  return (
    <Sheet open={selection !== null} onOpenChange={(open) => !open && onClose()}>
      <SheetContent
        className="gap-0 overflow-y-auto data-[side=right]:w-full data-[side=right]:sm:max-w-md"
        onCloseAutoFocus={(event) => {
          const el = opener.current;
          if (!el?.isConnected) return;
          event.preventDefault();
          el.focus();
        }}
      >
        <SheetHeader>
          <SheetTitle className="flex items-center gap-2">
            {task && <StatusDot tone={task.ghost ? "missing" : task.tone} />}
            <span className="min-w-0 truncate">{head.title}</span>
            {task?.status && <TaskStatusBadge status={task.status} />}
          </SheetTitle>
          <SheetDescription>{head.description}</SheetDescription>
        </SheetHeader>
        <div className="flex flex-col gap-3 px-4 pb-6">
          {gone && <p className="text-muted-foreground text-sm">{t("This sandbox no longer exists.")}</p>}
          {selection && task && (
            <TaskDetails
              task={task}
              focus={selection.kind}
              elapsedMs={elapsedMs}
              refMs={model.ref}
              docker={model.docker}
              scales={model.scaling.supported}
            />
          )}
          {selection && !selection.taskId && (selection.kind === "panel" || selection.kind === "runner") && (
            <ControlPlane model={model} focus={selection.kind} />
          )}
          {selection?.kind === "internet" && <EgressSink model={model} allowed now={model.ref + elapsedMs} />}
          {selection?.kind === "blocked" && <EgressSink model={model} allowed={false} now={model.ref + elapsedMs} />}
        </div>
      </SheetContent>
    </Sheet>
  );
}
