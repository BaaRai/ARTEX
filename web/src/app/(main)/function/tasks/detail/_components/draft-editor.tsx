"use client";

import * as React from "react";

import { AlertTriangleIcon, PlayIcon, SaveIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Task } from "@/lib/types";

import {
  draftFormErrors,
  draftFormFromTask,
  draftFormHasErrors,
  draftFormIsDirty,
  draftFormPatch,
  type DraftForm,
} from "../_state/draft-form";

const errorText: Record<string, string> = {
  "name-too-long": t("The task name must be at most 200 characters."),
  "description-required": t("A task needs a description."),
  "timeout-invalid": t("The timeout must be a whole number of minutes, or empty for no limit."),
};

/**
 * DraftEditor is the task page's draft state (issue #1590). A draft has no run
 * behind it, so instead of sessions and graphs it shows the two fields that are
 * still writable and the one action that starts it. The start call is the same
 * one the task list uses, and its refusals (goal gate, sandbox) are shown here
 * as text rather than as a toast that disappears.
 */
export function DraftEditor({ task, onStarted }: { task: Task; onStarted: () => void }) {
  const [original, setOriginal] = React.useState<DraftForm>(() => draftFormFromTask(task));
  const [form, setForm] = React.useState<DraftForm>(original);
  const [saving, setSaving] = React.useState(false);
  const [starting, setStarting] = React.useState(false);
  const [startError, setStartError] = React.useState("");

  // The page reloads the task after a save or a start; adopt the reloaded values
  // only when the form is clean, so a refresh never overwrites what is being typed.
  React.useEffect(() => {
    setOriginal((previous) => {
      const next = draftFormFromTask(task);
      setForm((current) => (draftFormIsDirty(previous, current) ? current : next));
      return next;
    });
  }, [task]);

  const errors = draftFormErrors(form);
  const dirty = draftFormIsDirty(original, form);

  function setField<K extends keyof DraftForm>(key: K, value: DraftForm[K]) {
    setForm((current) => ({ ...current, [key]: value }));
  }

  async function saveDraft() {
    if (draftFormHasErrors(errors)) return;
    const patch = draftFormPatch(original, form);
    if (Object.keys(patch).length === 0) return;
    setSaving(true);
    setStartError("");
    try {
      const updated = await api.updateTaskDraft(task.id, patch);
      setOriginal(draftFormFromTask(updated));
      setForm(draftFormFromTask(updated));
      toast.success(t("Draft saved"));
      onStarted();
    } catch (e) {
      toast.error(t("Saving the draft failed: {error}", { error: (e as Error).message }));
    } finally {
      setSaving(false);
    }
  }

  async function startTask() {
    setStarting(true);
    setStartError("");
    try {
      // A dirty form is saved first: starting must run exactly what is on screen,
      // not the last saved version of it.
      if (dirty) {
        if (draftFormHasErrors(errors)) {
          setStartError(t("Fix the fields marked below before starting."));
          return;
        }
        const updated = await api.updateTaskDraft(task.id, draftFormPatch(original, form));
        setOriginal(draftFormFromTask(updated));
        setForm(draftFormFromTask(updated));
      }
      await api.startTask(task.id);
      toast.success(t("Task #{id} started", { id: task.id }));
      onStarted();
    } catch (e) {
      setStartError((e as Error).message);
    } finally {
      setStarting(false);
    }
  }

  return (
    <Card className="mx-4 mt-4 lg:mx-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-sm">
          <span className="rounded-md border border-violet-500/20 bg-violet-500/15 px-2 py-0.5 text-xs font-medium text-violet-600 dark:text-violet-400">
            {t("Draft task")}
          </span>
          {t("Nothing has run yet")}
        </CardTitle>
        <CardDescription>
          {t(
            "A draft is saved but never started: no planner, no workers, no traffic. Edit it here, then start it. Starting runs the same checks a new task gets, including the goal gate and the sandbox check.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="grid gap-2">
          <Label htmlFor="draft-name">{t("Task name")}</Label>
          <Input
            id="draft-name"
            value={form.name}
            maxLength={200}
            placeholder={t("Optional")}
            onChange={(event) => setField("name", event.target.value)}
          />
          {errors.name && <p className="text-xs text-destructive">{errorText[errors.name]}</p>}
        </div>
        <div className="grid gap-2">
          <Label htmlFor="draft-description">{t("Description")}</Label>
          <Textarea
            id="draft-description"
            value={form.description}
            rows={4}
            onChange={(event) => setField("description", event.target.value)}
          />
          {errors.description && <p className="text-xs text-destructive">{errorText[errors.description]}</p>}
        </div>
        <div className="grid gap-2">
          <Label htmlFor="draft-goal">{t("Goal")}</Label>
          <Textarea
            id="draft-goal"
            value={form.goal}
            rows={5}
            placeholder={t("Name the target and what counts as success. The goal is checked when the task starts.")}
            onChange={(event) => setField("goal", event.target.value)}
          />
          <p className="text-muted-foreground text-xs">
            {t("The goal can stay empty while the draft is being written; it is checked when you start the task.")}
          </p>
        </div>
        <div className="grid gap-2">
          <Label htmlFor="draft-timeout">{t("Timeout (minutes, empty = no limit)")}</Label>
          <Input
            id="draft-timeout"
            value={form.timeoutMin}
            inputMode="numeric"
            className="w-40"
            onChange={(event) => setField("timeoutMin", event.target.value)}
          />
          {errors.timeout && <p className="text-xs text-destructive">{errorText[errors.timeout]}</p>}
        </div>
        {startError && (
          <div className="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 p-3 text-sm">
            <AlertTriangleIcon className="mt-0.5 size-4 shrink-0 text-destructive" />
            <div className="min-w-0">
              <p className="font-medium text-destructive">{t("The task did not start")}</p>
              <p className="break-words text-muted-foreground">{startError}</p>
            </div>
          </div>
        )}
        <div className="flex flex-wrap items-center justify-end gap-2">
          <Button variant="outline" onClick={() => void saveDraft()} disabled={!dirty || saving || starting}>
            {saving ? <Spinner data-icon="inline-start" /> : <SaveIcon data-icon="inline-start" />}
            {saving ? t("Saving") : t("Save draft")}
          </Button>
          <Button onClick={() => void startTask()} disabled={starting || saving}>
            {starting ? <Spinner data-icon="inline-start" /> : <PlayIcon data-icon="inline-start" />}
            {starting ? t("Starting") : t("Start task")}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
