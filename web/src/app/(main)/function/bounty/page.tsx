"use client";

import * as React from "react";

import { ExternalLink, RefreshCw, Search, ShieldCheck } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type {
  BountyAutomationStatus,
  BountyCredentialsStatus,
  BountyProgram,
  BountyProgramReview,
  BountyTaskStartResult,
} from "@/lib/types";

type CredentialForm = {
  hackerone_username: string;
  hackerone_token: string;
  bugcrowd_username: string;
  bugcrowd_token: string;
};
const blankCredentials: CredentialForm = {
  hackerone_username: "",
  hackerone_token: "",
  bugcrowd_username: "",
  bugcrowd_token: "",
};

function reward(program: BountyProgram): string {
  if (program.reward_status !== "published") return t("Reward amount not published");
  const currency = program.reward_currency ?? program.currency ?? "";
  const min = (program.min_reward_cents ?? 0) / 100;
  const max = (program.max_reward_cents ?? 0) / 100;
  const format = (amount: number) => new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 }).format(amount);
  return `${currency} ${format(min)}–${format(max)}`;
}

export default function BountyProgramsPage() {
  const [credentials, setCredentials] = React.useState<BountyCredentialsStatus | null>(null);
  const [automation, setAutomation] = React.useState<BountyAutomationStatus | null>(null);
  const [form, setForm] = React.useState(blankCredentials);
  const [programs, setPrograms] = React.useState<BountyProgram[]>([]);
  const [connectorErrors, setConnectorErrors] = React.useState<Record<string, string>>({});
  const [selected, setSelected] = React.useState<BountyProgram | null>(null);
  const [review, setReview] = React.useState<BountyProgramReview | null>(null);
  const [target, setTarget] = React.useState("");
  const [policyReviewed, setPolicyReviewed] = React.useState(false);
  const [result, setResult] = React.useState<BountyTaskStartResult | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");

  const refreshCredentials = React.useCallback(async () => {
    try {
      setCredentials(await api.bountyCredentials());
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);
  const refreshAutomation = React.useCallback(async () => {
    try {
      setAutomation(await api.bountyAutomationStatus());
    } catch {
      // Keep the last known queue state visible during a transient poll error.
    }
  }, []);
  React.useEffect(() => {
    void refreshCredentials();
  }, [refreshCredentials]);
  React.useEffect(() => {
    void refreshAutomation();
    const timer = window.setInterval(() => void refreshAutomation(), 10_000);
    return () => window.clearInterval(timer);
  }, [refreshAutomation]);

  async function saveCredentials(clear = false) {
    setBusy(true);
    setError("");
    try {
      const values = clear
        ? Object.fromEntries(Object.keys(blankCredentials).map((key) => [key, ""]))
        : Object.fromEntries(Object.entries(form).filter(([, value]) => value.trim()));
      setCredentials(await api.setBountyCredentials(values));
      setForm(blankCredentials);
      void refreshAutomation();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function discover() {
    setBusy(true);
    setError("");
    setResult(null);
    setSelected(null);
    setReview(null);
    try {
      const result = await api.discoverBountyPrograms();
      setPrograms(result.programs ?? []);
      setConnectorErrors(result.errors ?? {});
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function inspect(program: BountyProgram) {
    setBusy(true);
    setError("");
    setSelected(program);
    setReview(null);
    setTarget("");
    setPolicyReviewed(false);
    setResult(null);
    try {
      setReview(await api.bountyProgramReview(program.provider, program.id));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function startResearch() {
    if (!selected || !review || !target || !policyReviewed) return;
    setBusy(true);
    setError("");
    try {
      setResult(
        await api.startBountyTask(selected.provider, selected.id, {
          scope_hash: review.scope_hash,
          target,
          policy_reviewed: true,
        }),
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  const configured = Boolean(credentials?.hackerone_configured || credentials?.bugcrowd_configured);
  const automationQueue = Array.isArray(automation?.queue) ? automation.queue : [];
  const activeAutomationTasks = typeof automation?.active_tasks === "number" ? automation.active_tasks : 0;
  const reservedAutomationTasks = typeof automation?.reserved_tasks === "number" ? automation.reserved_tasks : 0;
  const maxAutomationTasks = typeof automation?.max_active_tasks === "number" ? automation.max_active_tasks : 3;
  return (
    <main className="mx-auto flex w-full max-w-6xl flex-col gap-6 p-4 md:p-6">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="font-semibold text-2xl">{t("Bounty Programs")}</h1>
          <p className="mt-1 max-w-3xl text-muted-foreground text-sm">
            {t(
              "Save researcher credentials to discover paid programs and automatically start up to three research tasks when their current rules clearly allow automation. Programs with ambiguous rules or unsupported targets wait for review.",
            )}
          </p>
        </div>
        <Button onClick={() => void discover()} disabled={busy || !configured}>
          <Search className="mr-2 size-4" />
          {t("Discover programs")}
        </Button>
      </header>

      {error && (
        <p
          role="alert"
          className="rounded-md border border-destructive/40 bg-destructive/5 p-3 text-destructive text-sm"
        >
          {error}
        </p>
      )}
      {result && (
        <p role="status" className="rounded-md border p-3 text-sm">
          {t("Research task")} {result.id}:{" "}
          {result.queued ? t("queued; it will start when a bounty research slot is free") : result.status}
        </p>
      )}

      <Card>
        <CardHeader>
          <CardTitle>{t("Automatic program queue")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-muted-foreground text-sm">
            {automation
              ? `${t("Active bounty tasks")}: ${activeAutomationTasks}/${maxAutomationTasks} · ${t("Reserved slots")}: ${reservedAutomationTasks}/${maxAutomationTasks}`
              : t("Loading automation status…")}
          </p>
          {automation?.last_sync_at && (
            <p className="text-muted-foreground text-xs">
              {t("Last sync")}: {new Date(automation.last_sync_at).toLocaleString()}
            </p>
          )}
          {automation?.sync_error && (
            <p role="status" className="text-destructive text-sm">
              {automation.sync_error}
            </p>
          )}
          {automationQueue.length ? (
            <ul className="space-y-2">
              {automationQueue.map((item) => (
                <li
                  key={`${item.provider}:${item.program_id}`}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border p-3 text-sm"
                >
                  <div className="min-w-0">
                    <p className="font-medium">
                      {item.name || item.program_id} <span className="text-muted-foreground">· {item.provider}</span>
                    </p>
                    <p className="text-muted-foreground">{item.reason}</p>
                    {item.target && (
                      <p className="break-all text-muted-foreground">
                        {t("Target")}: {item.target}
                      </p>
                    )}
                  </div>
                  <Badge variant={item.status === "running" ? "default" : "secondary"}>{t(item.status)}</Badge>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-muted-foreground text-sm">
              {t("No programs in the queue yet. Saving credentials starts discovery automatically.")}
            </p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("Researcher API credentials")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <p className="text-muted-foreground text-sm">
            {t(
              "Credentials are stored using ARTEX secret settings and never shown again. Saving them starts background discovery and policy review. Only programs with a published cash reward, an exact supported host, and clear permission for automated testing can start automatically. Reports are never submitted automatically.",
            )}
          </p>
          <div className="grid gap-4 md:grid-cols-2 md:gap-0">
            <section className="space-y-3 border-b pb-4 md:border-r md:border-b-0 md:pr-6 md:pb-0">
              <h2 className="font-medium">
                HackerOne {credentials?.hackerone_configured && <Badge variant="secondary">{t("Configured")}</Badge>}
              </h2>
              <div className="space-y-1">
                <Label htmlFor="h1-user">{t("API username")}</Label>
                <Input
                  id="h1-user"
                  autoComplete="off"
                  value={form.hackerone_username}
                  onChange={(e) => setForm({ ...form, hackerone_username: e.target.value })}
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor="h1-token">{t("API token")}</Label>
                <Input
                  id="h1-token"
                  type="password"
                  autoComplete="new-password"
                  value={form.hackerone_token}
                  onChange={(e) => setForm({ ...form, hackerone_token: e.target.value })}
                />
              </div>
            </section>
            <section className="space-y-3 pt-4 md:pt-0 md:pl-6">
              <h2 className="font-medium">
                Bugcrowd {credentials?.bugcrowd_configured && <Badge variant="secondary">{t("Configured")}</Badge>}
              </h2>
              <div className="space-y-1">
                <Label htmlFor="bc-user">{t("API username")}</Label>
                <Input
                  id="bc-user"
                  autoComplete="off"
                  value={form.bugcrowd_username}
                  onChange={(e) => setForm({ ...form, bugcrowd_username: e.target.value })}
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor="bc-token">{t("API token")}</Label>
                <Input
                  id="bc-token"
                  type="password"
                  autoComplete="new-password"
                  value={form.bugcrowd_token}
                  onChange={(e) => setForm({ ...form, bugcrowd_token: e.target.value })}
                />
              </div>
            </section>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button onClick={() => void saveCredentials()} disabled={busy}>
              {t("Save credentials")}
            </Button>
            <Button variant="outline" onClick={() => void saveCredentials(true)} disabled={busy}>
              {t("Clear credentials")}
            </Button>
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_minmax(320px,0.9fr)]">
        <Card>
          <CardHeader>
            <CardTitle>
              {t("Eligible programs")}{" "}
              <span className="font-normal text-muted-foreground text-sm">({programs.length})</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            {!programs.length && (
              <p className="text-muted-foreground text-sm">
                {t("Save researcher credentials, then discover programs.")}
              </p>
            )}
            {Object.entries(connectorErrors).map(([provider, message]) => (
              <p key={provider} role="status" className="rounded border p-2 text-sm">
                {provider}: {message}
              </p>
            ))}
            {programs.map((program) => (
              <article
                key={`${program.provider}:${program.id}`}
                className="flex flex-col gap-3 rounded-lg border p-3 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0">
                  <h3 className="truncate font-medium">{program.name}</h3>
                  <p className="text-muted-foreground text-sm">
                    {program.provider === "hackerone" ? "HackerOne" : "Bugcrowd"} · {reward(program)}
                  </p>
                </div>
                <Button variant="outline" onClick={() => void inspect(program)} disabled={busy} className="shrink-0">
                  {t("Review scope")}
                </Button>
              </article>
            ))}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>{t("Review rules and scope")}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            {!selected && (
              <p className="text-muted-foreground text-sm">
                {t("Select a program to refresh its current rules and scope.")}
              </p>
            )}
            {selected && (
              <>
                <div>
                  <h3 className="font-medium">{selected.name}</h3>
                  <a
                    className="inline-flex items-center gap-1 text-primary text-sm underline"
                    href={selected.url}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    {t("Open official program page")}
                    <ExternalLink className="size-3" />
                  </a>
                </div>
                {!review && (
                  <Button variant="outline" onClick={() => void inspect(selected)} disabled={busy}>
                    <RefreshCw className="mr-2 size-4" />
                    {t("Refresh current rules and scope")}
                  </Button>
                )}
                {review && (
                  <>
                    <div className="max-h-64 space-y-2 overflow-auto rounded-md border p-3 text-sm">
                      <h4 className="font-medium">{t("In-scope assets")}</h4>
                      {(review.program.scope ?? []).map((item) => (
                        <label
                          key={`${item.kind}:${item.value}`}
                          className="flex cursor-pointer items-start gap-2 border-b py-2 last:border-0"
                        >
                          <input
                            type="radio"
                            name="scope-target"
                            className="mt-1"
                            disabled={!item.reward_eligible}
                            checked={target === item.value}
                            onChange={() => setTarget(item.value)}
                          />
                          <span className={`min-w-0 break-all ${item.reward_eligible ? "" : "opacity-60"}`}>
                            <strong>{item.value}</strong>
                            {item.description && (
                              <span className="block text-muted-foreground">{item.description}</span>
                            )}
                            {!item.reward_eligible && (
                              <span className="block text-muted-foreground">
                                {t("No monetary reward published for this target")}
                              </span>
                            )}
                          </span>
                        </label>
                      ))}
                      {(review.program.exclusions ?? []).length > 0 && (
                        <>
                          <h4 className="pt-2 font-medium">{t("Out of scope")}</h4>
                          {review.program.exclusions?.map((item) => (
                            <p key={`${item.kind}:${item.value}`} className="break-all text-muted-foreground">
                              {item.value}
                              {item.description ? ` — ${item.description}` : ""}
                            </p>
                          ))}
                        </>
                      )}
                      {review.program.policy && (
                        <>
                          <h4 className="pt-2 font-medium">{t("Program policy")}</h4>
                          <p className="whitespace-pre-wrap break-words text-muted-foreground">
                            {review.program.policy}
                          </p>
                        </>
                      )}
                    </div>
                    <p className="text-muted-foreground text-xs">
                      {t(
                        "Scope refreshed from the provider just now. Review the full current rules on the official page before activation.",
                      )}
                    </p>
                    <label htmlFor="bounty-policy-reviewed" className="flex items-start gap-2 text-sm">
                      <Checkbox
                        id="bounty-policy-reviewed"
                        checked={policyReviewed}
                        onCheckedChange={(checked) => setPolicyReviewed(checked === true)}
                      />
                      <span>{t("I reviewed the current full program rules and scope on the official page.")}</span>
                    </label>
                    <Button onClick={() => void startResearch()} disabled={busy || !target || !policyReviewed}>
                      <ShieldCheck className="mr-2 size-4" />
                      {t("Approve and create research task")}
                    </Button>
                  </>
                )}
              </>
            )}
          </CardContent>
        </Card>
      </div>
    </main>
  );
}
