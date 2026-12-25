// Draft task form state (issue #1590). A draft is the one task state whose
// description and goal can still change, so the edit form keeps its own copy of
// them and asks these helpers what to send: only the fields that actually moved,
// so an untouched field never overwrites a change made in another tab.

import type { Task } from "@/lib/types";

export type DraftForm = {
  name: string;
  description: string;
  goal: string;
  /** Task-level timeout in minutes as typed; "" and "0" both mean no limit. */
  timeoutMin: string;
};

export type DraftFormErrors = {
  name?: string;
  description?: string;
  timeout?: string;
};

export type DraftFormPatch = {
  name?: string;
  description?: string;
  goal?: string;
  timeoutSeconds?: number;
};

/** The task's timeout in whole minutes, as the form shows it. */
export function timeoutMinutes(task: Task): string {
  const seconds = task.timeout_seconds ?? 0;
  if (!seconds || seconds <= 0) return "";
  return String(Math.round(seconds / 60));
}

export function draftFormFromTask(task: Task): DraftForm {
  return {
    name: task.name ?? "",
    description: task.description ?? "",
    goal: task.goal ?? "",
    timeoutMin: timeoutMinutes(task),
  };
}

/** Parses the minutes field. Anything unreadable or negative means no limit. */
export function timeoutSecondsFromMinutes(value: string): number {
  const minutes = Math.floor(Number(value) || 0);
  return minutes > 0 ? minutes * 60 : 0;
}

/**
 * Errors that block a save. A draft may keep an empty goal on purpose: the goal
 * gate runs at start, so an unfinished goal is a valid saved state. A missing
 * description is not, because the task list identifies a task by it.
 */
export function draftFormErrors(form: DraftForm): DraftFormErrors {
  const errors: DraftFormErrors = {};
  if (form.name.trim().length > 200) errors.name = "name-too-long";
  if (form.description.trim() === "") errors.description = "description-required";
  const raw = form.timeoutMin.trim();
  if (raw !== "" && (!Number.isFinite(Number(raw)) || Number(raw) < 0)) errors.timeout = "timeout-invalid";
  return errors;
}

export function draftFormHasErrors(errors: DraftFormErrors): boolean {
  return Object.keys(errors).length > 0;
}

/** Only the fields whose value changed, in the shape PATCH /tasks/{id}/draft takes. */
export function draftFormPatch(original: DraftForm, form: DraftForm): DraftFormPatch {
  const patch: DraftFormPatch = {};
  if (form.name.trim() !== original.name.trim()) patch.name = form.name.trim();
  if (form.description.trim() !== original.description.trim()) patch.description = form.description.trim();
  if (form.goal.trim() !== original.goal.trim()) patch.goal = form.goal.trim();
  if (timeoutSecondsFromMinutes(form.timeoutMin) !== timeoutSecondsFromMinutes(original.timeoutMin)) {
    patch.timeoutSeconds = timeoutSecondsFromMinutes(form.timeoutMin);
  }
  return patch;
}

export function draftFormIsDirty(original: DraftForm, form: DraftForm): boolean {
  return Object.keys(draftFormPatch(original, form)).length > 0;
}
