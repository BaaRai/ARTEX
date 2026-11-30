"use client";

import * as React from "react";

import { RotateCcwIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { FindingRetest } from "@/lib/types";

interface FindingRetestDialogProps {
  /** One id for a single retest; several for a bulk retest from the list selection. */
  findingIds: string[];
  findingName?: string;
  onClose: () => void;
  onStarted?: (retest: FindingRetest) => void;
}

// Mounted only while open; notes cleared on close. The list and detail share the submit lock and error handling; stays on the current page after starting.
export function FindingRetestDialog({ findingIds, findingName, onClose, onStarted }: FindingRetestDialogProps) {
  const notesId = React.useId();
  const [notes, setNotes] = React.useState("");
  const [submitting, setSubmitting] = React.useState(false);
  const submitLock = React.useRef(false);

  async function start() {
    if (submitLock.current) return;
    submitLock.current = true;
    setSubmitting(true);
    let started = 0;
    let existing = 0;
    let failed = 0;
    let lastError = "";
    // Sequential: each request only queues a background session, and this keeps the server from a burst of N parallel creates.
    for (const id of findingIds) {
      try {
        const result = await api.startFindingRetest(id, notes.trim());
        onStarted?.(result.retest);
        if (result.created) started++;
        else existing++;
      } catch (e) {
        failed++;
        lastError = (e as Error).message;
      }
    }
    if (failed === 0) onClose();
    if (findingIds.length === 1) {
      if (failed > 0) toast.error(t("Failed to start retest: {error}", { error: lastError }));
      else
        toast.success(
          started > 0
            ? t("Retest started; click 'Retesting' to view the session")
            : t("This vulnerability is already being retested; view the existing session"),
        );
    } else {
      const summary = t("Retests started: {started}, already running: {existing}, failed: {failed}", {
        started,
        existing,
        failed,
      });
      if (failed > 0) toast.error(`${summary}. ${t("Failed to start retest: {error}", { error: lastError })}`);
      else toast.success(summary);
    }
    submitLock.current = false;
    setSubmitting(false);
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !submitLock.current && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            {findingIds.length === 1
              ? t("Retest vulnerability #{id}", { id: findingIds[0] })
              : t("Retest {count} vulnerabilities", { count: findingIds.length })}
          </DialogTitle>
          <DialogDescription className="break-words">
            {findingName ? <span className="mb-2 block">{findingName}</span> : null}
            {t(
              'Retest Agent reads the original evidence and test constraints, then runs targeted verification in a separate session. When the retest completes successfully and confirms the fix, the vulnerability status automatically becomes "Fixed"; other verdicts keep the current status.',
            )}
          </DialogDescription>
        </DialogHeader>
        <FieldGroup>
          <Field data-disabled={submitting}>
            <FieldLabel htmlFor={notesId}>{t("Notes (optional)")}</FieldLabel>
            <Textarea
              id={notesId}
              value={notes}
              maxLength={4000}
              rows={4}
              disabled={submitting}
              onChange={(e) => setNotes(e.target.value)}
              placeholder={t("e.g. verify the original endpoint with the original test account; fix version is v2.")}
            />
            <FieldDescription>
              {t("Add the fix version, test conditions, or limitations of this run.")}
            </FieldDescription>
          </Field>
        </FieldGroup>
        <DialogFooter>
          <Button variant="outline" disabled={submitting} onClick={onClose}>
            {t("Cancel")}
          </Button>
          <Button disabled={submitting} onClick={() => void start()}>
            {submitting ? <Spinner data-icon="inline-start" /> : <RotateCcwIcon data-icon="inline-start" />}
            {submitting ? t("Creating…") : t("Start retest")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
