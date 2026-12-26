"use client";

import * as React from "react";

import { ArrowRight, Globe, Loader2, LogIn, Network, Server, ShieldCheck, Sparkles } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { Task } from "@/lib/types";
import { cn } from "@/lib/utils";

import { SimpleRun } from "./_components/simple-run";
import {
  buildDescription,
  buildGoal,
  CHECKS,
  type CheckId,
  checkById,
  friendlyTaskStatus,
  normalizeTarget,
} from "./_lib/checks";

const ICONS: Record<CheckId, React.ComponentType<{ className?: string }>> = {
  website: Globe,
  webapp: LogIn,
  server: Server,
  domain: Network,
};

function taskIssueCount(task: Task): number {
  const counts = task.findings;
  if (!counts) return 0;
  return counts.critical + counts.high + counts.medium + counts.low;
}

export default function SimplePage() {
  const [selected, setSelected] = React.useState<CheckId>("website");
  const [target, setTarget] = React.useState("");
  const [notes, setNotes] = React.useState("");
  const [authorized, setAuthorized] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [formError, setFormError] = React.useState("");
  const [taskId, setTaskId] = React.useState<string | null>(null);
  const [recent, setRecent] = React.useState<Task[]>([]);

  const check = checkById(selected);

  const loadRecent = React.useCallback(() => {
    api
      .tasks()
      .then((result) => setRecent(result.tasks.slice(0, 5)))
      .catch(() => setRecent([]));
  }, []);

  React.useEffect(() => {
    const id = new URLSearchParams(window.location.search).get("id");
    if (id) setTaskId(id);
    loadRecent();
  }, [loadRecent]);

  const openTask = (id: string) => {
    setTaskId(id);
    window.history.replaceState(null, "", `/simple?id=${encodeURIComponent(id)}`);
  };

  const startAnother = () => {
    setTaskId(null);
    setTarget("");
    setNotes("");
    setAuthorized(false);
    setFormError("");
    window.history.replaceState(null, "", "/simple");
    loadRecent();
  };

  const start = async (event: React.FormEvent) => {
    event.preventDefault();
    setFormError("");
    let normalized: string;
    try {
      normalized = normalizeTarget(selected, target);
    } catch (e) {
      setFormError((e as Error).message);
      return;
    }
    if (!authorized) {
      setFormError("Please confirm that you own this system or have permission to test it.");
      return;
    }
    setBusy(true);
    try {
      const created = await api.createTask({
        name: `${check.title} - ${normalized}`,
        description: buildDescription(check, normalized, notes),
        goal: buildGoal(check, normalized),
        timeoutSeconds: 30 * 60,
        seedFirstIntent: true,
        coverageEnabled: true,
        turbo: true,
      });
      openTask(created.id);
      loadRecent();
    } catch (e) {
      setFormError(`Could not start the check: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  };

  if (taskId) {
    return <SimpleRun taskId={taskId} onNew={startAnother} />;
  }

  return (
    <div className="space-y-8">
      <div className="space-y-2">
        <div className="flex items-center gap-2 text-muted-foreground text-xs">
          <Sparkles className="size-3.5" />
          Simple mode
        </div>
        <h1 className="font-semibold text-2xl tracking-tight sm:text-3xl">What would you like to check?</h1>
        <p className="max-w-2xl text-muted-foreground">
          Pick the closest option, enter one address, and the assistant will look for security problems and explain them
          in plain language. No security knowledge needed.
        </p>
      </div>

      <div className="grid gap-3 sm:grid-cols-2">
        {CHECKS.map((option) => {
          const Icon = ICONS[option.id];
          const isSelected = option.id === selected;
          return (
            <button
              key={option.id}
              type="button"
              aria-pressed={isSelected}
              onClick={() => setSelected(option.id)}
              className={cn(
                "rounded-xl border bg-card p-4 text-left transition hover:border-primary/50 hover:shadow-sm",
                isSelected && "border-primary shadow-sm ring-2 ring-primary/20",
              )}
            >
              <div className="flex items-start gap-3">
                <span
                  className={cn(
                    "flex size-9 shrink-0 items-center justify-center rounded-lg bg-muted",
                    isSelected && "bg-primary text-primary-foreground",
                  )}
                >
                  <Icon className="size-4" />
                </span>
                <span className="space-y-1">
                  <span className="block font-medium">{option.title}</span>
                  <span className="block text-muted-foreground text-sm leading-snug">{option.blurb}</span>
                </span>
              </div>
            </button>
          );
        })}
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Tell us what to check</CardTitle>
          <CardDescription>Only this address is tested. You can add context below if it helps.</CardDescription>
        </CardHeader>
        <CardContent>
          <form className="space-y-5" onSubmit={start}>
            <div className="space-y-2">
              <Label htmlFor="simple-target">
                {selected === "website" || selected === "webapp" ? "Website address" : null}
                {selected === "server" ? "Server address, IP or network" : null}
                {selected === "domain" ? "Domain name" : null}
              </Label>
              <Input
                id="simple-target"
                value={target}
                onChange={(event) => setTarget(event.target.value)}
                placeholder={check.placeholder}
                autoComplete="off"
                spellCheck={false}
                className="h-10 text-base"
              />
              <p className="text-muted-foreground text-xs">
                Example: <span className="font-mono">{check.sample}</span>
              </p>
            </div>

            <div className="space-y-2">
              <Label htmlFor="simple-notes">Anything we should know? (optional)</Label>
              <Textarea
                id="simple-notes"
                value={notes}
                onChange={(event) => setNotes(event.target.value)}
                placeholder="A login page, a feature you are worried about, a test account, or a time window when testing is allowed."
                className="min-h-20"
              />
            </div>

            <div className="flex items-start gap-3 rounded-lg border bg-muted/40 p-3">
              <Checkbox
                id="simple-authorization"
                checked={authorized}
                onCheckedChange={(value) => setAuthorized(!!value)}
                className="mt-0.5"
              />
              <div className="space-y-1">
                <Label htmlFor="simple-authorization" className="leading-snug">
                  I own this system or have written permission to test it.
                </Label>
                <p className="text-muted-foreground text-xs">
                  Checks send real requests to the address above. Never test a system you do not control.
                </p>
              </div>
            </div>

            {formError ? <p className="text-destructive text-sm">{formError}</p> : null}

            <div className="flex flex-wrap items-center gap-3">
              <Button type="submit" disabled={busy} className="h-11 px-5 text-base">
                {busy ? <Loader2 className="size-4 animate-spin" /> : <ShieldCheck className="size-4" />}
                {busy ? "Starting..." : "Start the check"}
              </Button>
              <span className="text-muted-foreground text-xs">
                Usually takes 10-30 minutes. You can close this page.
              </span>
            </div>
          </form>
        </CardContent>
      </Card>

      {recent.length > 0 ? (
        <section className="space-y-3">
          <div className="flex items-baseline justify-between gap-2">
            <h2 className="font-medium text-lg">Recent checks</h2>
            <span className="text-muted-foreground text-xs">Click one to see its results</span>
          </div>
          <div className="grid gap-2">
            {recent.map((task) => {
              const issues = taskIssueCount(task);
              return (
                <button
                  key={task.id}
                  type="button"
                  onClick={() => openTask(task.id)}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border bg-card px-4 py-3 text-left transition hover:border-primary/40 hover:bg-muted/40"
                >
                  <span className="min-w-0 space-y-0.5">
                    <span className="block truncate font-medium text-sm">
                      {task.name?.trim() || task.description.split("\n")[0] || "Untitled check"}
                    </span>
                    <span className="block text-muted-foreground text-xs">
                      {task.created_at ? new Date(task.created_at).toLocaleDateString() : ""}
                      {issues > 0 ? ` - ${issues} issue${issues === 1 ? "" : "s"} found` : ""}
                    </span>
                  </span>
                  <span className="flex items-center gap-2">
                    <Badge variant="outline">{friendlyTaskStatus(task.status).label}</Badge>
                    <ArrowRight className="size-4 text-muted-foreground" />
                  </span>
                </button>
              );
            })}
          </div>
        </section>
      ) : null}
    </div>
  );
}
