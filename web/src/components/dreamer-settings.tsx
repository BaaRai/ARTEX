"use client";

import * as React from "react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import { intlLocale, t } from "@/i18n";
import { http } from "@/lib/api";
import { ApiError } from "@/lib/api-fetch";

interface DreamerSettingsValue {
  enabled: boolean;
  revision: string;
  passes_today: number;
  input_tokens: number;
  output_tokens: number;
  last_error?: string;
  last_run_at?: string;
}

async function requestSettings(path: string, init: RequestInit) {
  const value = await http<DreamerSettingsValue>(path, { cache: "no-store", ...init });
  if (typeof value.enabled !== "boolean" || typeof value.revision !== "string" || !/^[0-9]+$/.test(value.revision)) {
    throw new Error("invalid settings");
  }
  return value;
}

export function DreamerSettings({ taskId }: { taskId: string }) {
  const [stored, setStored] = React.useState<DreamerSettingsValue | null>(null);
  const [enabled, setEnabled] = React.useState(false);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState("");
  const [reload, setReload] = React.useState(0);
  const saveRequest = React.useRef<AbortController | null>(null);
  const path = `/tasks/${encodeURIComponent(taskId)}/dreamer/settings`;

  // biome-ignore lint/correctness/useExhaustiveDependencies: reload is an explicit retry/refresh signal.
  React.useEffect(() => {
    const request = new AbortController();
    setLoading(true);
    setStored(null);
    setError("");
    requestSettings(path, { signal: request.signal })
      .then((value) => {
        if (request.signal.aborted) return;
        setStored(value);
        setEnabled(value.enabled);
      })
      .catch(() => {
        if (!request.signal.aborted) setError(t("Could not load Dreamer settings. Reload to retry."));
      })
      .finally(() => {
        if (!request.signal.aborted) setLoading(false);
      });
    return () => {
      request.abort();
      saveRequest.current?.abort();
    };
  }, [path, reload]);

  async function save() {
    if (loading || saving || !stored) return;
    const request = new AbortController();
    saveRequest.current = request;
    setSaving(true);
    setError("");
    try {
      const value = await requestSettings(path, {
        method: "PUT",
        body: JSON.stringify({ enabled, revision: stored.revision }),
        signal: request.signal,
      });
      if (value.enabled !== enabled) throw new Error("unexpected saved setting");
      if (request.signal.aborted) return;
      setStored(value);
      setEnabled(value.enabled);
    } catch (err) {
      if (request.signal.aborted) return;
      // A lost response can hide a committed change. Read once without replaying the PUT.
      setStored(null);
      try {
        const current = await requestSettings(path, { signal: request.signal });
        if (request.signal.aborted) return;
        setStored(current);
        if (err instanceof ApiError && err.status === 409) {
          setEnabled(current.enabled);
          setError(t("Dreamer settings changed elsewhere. Review the current setting before saving again."));
        } else if (current.enabled !== enabled) {
          setError(t("Could not save Dreamer settings. Your change is still here."));
        }
      } catch {
        if (!request.signal.aborted) setError(t("Could not load Dreamer settings. Reload to retry."));
      }
    } finally {
      if (!request.signal.aborted) {
        setSaving(false);
        saveRequest.current = null;
      }
    }
  }

  return (
    <Card data-testid="dreamer-settings">
      <CardHeader>
        <CardTitle>Dreamer</CardTitle>
        <CardDescription id="dreamer-effects" className="space-y-1">
          <p>
            {t(
              "When you enable Dreamer and save, it reviews task records and adds unverified facts or open intents without further approval. These can affect what the task does next.",
            )}
          </p>
          <p>
            {t("Turning Dreamer off and saving stops new additions. Existing candidates, facts and intents remain.")}
          </p>
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex items-center justify-between gap-4">
          <label htmlFor="dreamer-enabled" className="font-medium text-sm">
            {t("Enable Dreamer for this task")}
          </label>
          <Switch
            id="dreamer-enabled"
            aria-describedby="dreamer-effects"
            checked={enabled}
            onCheckedChange={setEnabled}
            disabled={loading || saving || !stored}
          />
        </div>
        <p className="text-sm text-muted-foreground">
          {t(
            "Off by default. Runs only while the task is active, with at least five minutes between attempts and up to 48 attempts per day.",
          )}
        </p>
        {stored && (
          <div className="space-y-1 text-xs text-muted-foreground" data-testid="dreamer-saved-status">
            <p>{stored.enabled ? t("Enabled") : t("Disabled")}</p>
            <p>{t("Attempts today: {count}", { count: stored.passes_today ?? 0 })}</p>
            <p>
              {t("Dreamer tokens: {input} input / {output} output", {
                input: (stored.input_tokens ?? 0).toLocaleString(intlLocale),
                output: (stored.output_tokens ?? 0).toLocaleString(intlLocale),
              })}
            </p>
            {stored.last_run_at && (
              <p>
                {t("Last completed pass: {time}", { time: new Date(stored.last_run_at).toLocaleString(intlLocale) })}
              </p>
            )}
            {stored.last_error && (
              <p>
                {stored.last_error === "model_unavailable"
                  ? t("Configure an available LLM profile to run Dreamer.")
                  : t("The last attempt did not complete. It will retry within the normal limits.")}
              </p>
            )}
          </div>
        )}
        {error && (
          <p role="alert" className="text-sm text-destructive">
            {error}
          </p>
        )}
        <div className="flex flex-wrap items-center gap-2">
          <Button onClick={save} disabled={loading || saving || !stored || enabled === stored.enabled}>
            {saving ? t("Saving…") : t("Save")}
          </Button>
          <Button variant="outline" onClick={() => setReload((n) => n + 1)} disabled={loading || saving}>
            {t("Reload")}
          </Button>
          <a
            className="text-sm underline"
            href={`/function/tasks/detail/?id=${encodeURIComponent(taskId)}&tab=broadcast`}
          >
            {t("View Dreamer candidates")}
          </a>
        </div>
      </CardContent>
    </Card>
  );
}
