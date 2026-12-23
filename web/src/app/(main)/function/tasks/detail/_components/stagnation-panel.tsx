"use client";

import * as React from "react";

import { TimerOffIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Task } from "@/lib/types";

/** Hours shown for a stored minute threshold; 0 or absent is an empty field. */
function hoursFromMinutes(minutes: number | undefined): string {
  if (!minutes || minutes <= 0) return "";
  return String(Math.round((minutes / 60) * 10) / 10);
}

function minutesFromHours(value: string): number {
  const hours = Number(value);
  if (!Number.isFinite(hours) || hours <= 0) return 0;
  return Math.round(hours * 60);
}

/**
 * StagnationPanel is the per-task stagnation brake (issue #2055): stop the task
 * when it has produced nothing new for a while, or after it has spent a set
 * number of input tokens since its last finding. It is off unless the operator
 * turns it on, because a long silence is often followed by real findings.
 */
export function StagnationPanel({ task, onUpdated }: { task: Task; onUpdated: () => void }) {
  const [enabled, setEnabled] = React.useState(Boolean(task.stagnation_stop));
  const [quietHours, setQuietHours] = React.useState(hoursFromMinutes(task.stagnation_quiet_minutes));
  const [maxTokens, setMaxTokens] = React.useState(
    task.stagnation_max_input_tokens ? String(task.stagnation_max_input_tokens) : "",
  );
  const [saving, setSaving] = React.useState(false);
  const terminal = ["done", "failed", "timeout"].includes(task.status);

  React.useEffect(() => {
    setEnabled(Boolean(task.stagnation_stop));
    setQuietHours(hoursFromMinutes(task.stagnation_quiet_minutes));
    setMaxTokens(task.stagnation_max_input_tokens ? String(task.stagnation_max_input_tokens) : "");
  }, [task]);

  const quietMinutes = minutesFromHours(quietHours);
  const tokens = Math.max(0, Math.floor(Number(maxTokens) || 0));
  const thresholdsMissing = enabled && quietMinutes === 0 && tokens === 0;
  const stoppedByPolicy = Boolean(task.stagnation_stopped_at);

  async function save() {
    if (thresholdsMissing) return;
    setSaving(true);
    try {
      await api.setStagnationPolicy(task.id, {
        enabled,
        quietMinutes,
        maxInputTokens: tokens,
      });
      toast.success(t("Policy saved"));
      onUpdated();
    } catch (e) {
      toast.error(t("Saving failed: {error}", { error: (e as Error).message }));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Card className="mx-4 mt-4 lg:mx-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-sm">
          <TimerOffIcon className="size-4" />
          {t("Stagnation stop")}
          {stoppedByPolicy && (
            <span className="rounded-md border border-amber-500/20 bg-amber-500/15 px-2 py-0.5 text-xs font-medium text-amber-600 dark:text-amber-400">
              {t("This task was stopped by this policy")}
            </span>
          )}
        </CardTitle>
        <CardDescription>
          {t(
            "Stop the task when it stops producing findings instead of waiting for the timeout. Off by default: a long silence is sometimes followed by real findings, so each task decides. The activity log records what was measured and what the limit was when it fires.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex items-center gap-2">
          <Switch id="stagnation-enabled" checked={enabled} disabled={terminal} onCheckedChange={setEnabled} />
          <Label htmlFor="stagnation-enabled">{t("Stop when the task stops producing findings")}</Label>
        </div>
        <div className="flex flex-wrap gap-4">
          <div className="grid gap-2">
            <Label htmlFor="stagnation-hours">{t("Quiet hours since the last finding (empty = off)")}</Label>
            <Input
              id="stagnation-hours"
              value={quietHours}
              inputMode="decimal"
              className="w-40"
              disabled={terminal || !enabled}
              onChange={(event) => setQuietHours(event.target.value)}
            />
          </div>
          <div className="grid gap-2">
            <Label htmlFor="stagnation-tokens">{t("Input tokens since the last finding (empty = off)")}</Label>
            <Input
              id="stagnation-tokens"
              value={maxTokens}
              inputMode="numeric"
              className="w-48"
              disabled={terminal || !enabled}
              onChange={(event) => setMaxTokens(event.target.value)}
            />
          </div>
        </div>
        {thresholdsMissing && (
          <p className="text-xs text-destructive">
            {t("Set at least one threshold, or turn the switch off; a policy with no threshold does nothing.")}
          </p>
        )}
        <div className="flex justify-end">
          <Button variant="outline" onClick={() => void save()} disabled={terminal || saving || thresholdsMissing}>
            {saving && <Spinner data-icon="inline-start" />}
            {saving ? t("Saving") : t("Save policy")}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
