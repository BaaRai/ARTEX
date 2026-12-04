"use client";

import * as React from "react";

import { ShieldCheckIcon } from "lucide-react";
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
import { api } from "@/lib/api";
import type { FindingDetection } from "@/lib/types";

interface FindingDetectionDialogProps {
  findingId: string;
  findingName?: string;
  onClose: () => void;
  onStarted?: (run: FindingDetection) => void;
}

// Mounted only while open; notes cleared on close. The Findings list, the task tab and the details page share the
// submit lock and the error handling. The server answers with the run: a start while a run is active returns that run.
export function FindingDetectionDialog({ findingId, findingName, onClose, onStarted }: FindingDetectionDialogProps) {
  const notesId = React.useId();
  const [notes, setNotes] = React.useState("");
  const [submitting, setSubmitting] = React.useState(false);
  const submitLock = React.useRef(false);

  async function start() {
    if (submitLock.current) return;
    submitLock.current = true;
    setSubmitting(true);
    try {
      const run = await api.startFindingDetection(findingId, notes.trim());
      onStarted?.(run);
      onClose();
      toast.success(`Detection run #${run.id} is ${run.status === "pending" ? "queued" : run.status}`);
    } catch (e) {
      toast.error(`Failed to start detection: ${(e as Error).message}`);
    } finally {
      submitLock.current = false;
      setSubmitting(false);
    }
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !submitLock.current && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Generate detections for vulnerability #{findingId}</DialogTitle>
          <DialogDescription className="break-words">
            {findingName ? <span className="mb-2 block">{findingName}</span> : null}
            Builds detection rules for the technology where this vulnerability was found and validates them against lab
            telemetry. The run never contacts the target, and its results are not shown to the planner or the workers.
            If a run is already active for this vulnerability, that run is kept.
          </DialogDescription>
        </DialogHeader>
        <FieldGroup>
          <Field data-disabled={submitting}>
            <FieldLabel htmlFor={notesId}>Notes (optional)</FieldLabel>
            <Textarea
              id={notesId}
              value={notes}
              maxLength={4000}
              rows={4}
              disabled={submitting}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="e.g. the WAF in front of the application is Imperva; focus on the login endpoint."
            />
            <FieldDescription>Context for the run, such as the log sources you know exist.</FieldDescription>
          </Field>
        </FieldGroup>
        <DialogFooter>
          <Button variant="outline" disabled={submitting} onClick={onClose}>
            Cancel
          </Button>
          <Button disabled={submitting} onClick={() => void start()}>
            {submitting ? <Spinner data-icon="inline-start" /> : <ShieldCheckIcon data-icon="inline-start" />}
            {submitting ? "Starting…" : "Generate detections"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
