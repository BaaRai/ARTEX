"use client";

import * as React from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { http } from "@/lib/api";
import {
  EMPTY_PROGRAM_SCOPE_PREVIEW,
  EMPTY_PROGRAM_SCOPE_VALUE,
  normalizeProgramScopePreview,
  PROGRAM_SCOPE_PATHS,
  type ProgramScopeMode,
  type ProgramScopePreview,
  type ProgramScopeValue,
  programScopeDraft,
  programScopeEntryKindLabel,
  programScopeIssueText,
  programScopeLineCount,
  programScopeSelectionApplies,
  programScopeSummary,
  programScopeWarningText,
} from "@/lib/program-scope";

// Program scope box for the task form (#519). The operator pastes a bounty
// program's scope page and sees what every line becomes before the task is
// created: in-scope lines become task scope, out-of-scope lines become block
// rules, and a line that cannot be read is listed with its line number.
//
// The server parses; this component only decides when to ask. It sends the same
// body the task creation sends, so the preview cannot disagree with the task
// that is finally created.

type SavedProgram = {
  id: number;
  name: string;
  source_url: string;
  in_scope: string;
  out_scope: string;
  company_id?: number;
};

const PREVIEW_DEBOUNCE_MS = 400;

export function ProgramScopeEditor({
  value,
  onChange,
  companyID,
  disabled = false,
}: {
  value: ProgramScopeValue;
  onChange: (value: ProgramScopeValue) => void;
  companyID?: number;
  disabled?: boolean;
}) {
  const [preview, setPreview] = React.useState<ProgramScopePreview>(EMPTY_PROGRAM_SCOPE_PREVIEW);
  const [previewError, setPreviewError] = React.useState("");
  const [programs, setPrograms] = React.useState<SavedProgram[]>([]);
  const [busy, setBusy] = React.useState(false);
  // The latest value, for continuations that finish after the operator moved on.
  const latest = React.useRef(value);
  latest.current = value;

  const draft = React.useMemo(
    () => programScopeDraft(value.mode, { text: value.text, inScope: value.inScope, outScope: value.outScope }),
    [value.mode, value.text, value.inScope, value.outScope],
  );
  const body = React.useMemo(() => JSON.stringify(draft), [draft]);

  // Ask for a preview while the operator types. The request is debounced and the
  // answer of an older request is dropped, so a slow preview never overwrites a
  // newer one.
  React.useEffect(() => {
    const empty =
      programScopeLineCount(draft.text) === 0 &&
      programScopeLineCount(draft.in_scope) === 0 &&
      programScopeLineCount(draft.out_scope) === 0;
    if (empty) {
      setPreview(EMPTY_PROGRAM_SCOPE_PREVIEW);
      setPreviewError("");
      return;
    }
    let cancelled = false;
    const timer = setTimeout(() => {
      http<ProgramScopePreview>(PROGRAM_SCOPE_PATHS.preview, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body,
      })
        .then((result) => {
          if (cancelled) return;
          // http() gives back undefined for a 204 or an empty body, and a mock
          // route answers {}: normalise rather than trust the shape.
          setPreview(normalizeProgramScopePreview(result));
          setPreviewError("");
        })
        .catch((err: unknown) => {
          if (cancelled) return;
          // The table on screen describes the previous draft, so drop it: an error
          // next to a stale table reads as if the table had been accepted.
          setPreview(EMPTY_PROGRAM_SCOPE_PREVIEW);
          setPreviewError(err instanceof Error ? err.message : t("Could not read this scope"));
        });
    }, PREVIEW_DEBOUNCE_MS);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [body, draft.text, draft.in_scope, draft.out_scope]);

  React.useEffect(() => {
    let cancelled = false;
    const query = companyID && companyID > 0 ? `?company=${companyID}` : "";
    http<{ programs: SavedProgram[] }>(`${PROGRAM_SCOPE_PATHS.programs}${query}`)
      .then((result) => {
        if (!cancelled) setPrograms(result?.programs ?? []);
      })
      .catch(() => {
        if (!cancelled) setPrograms([]);
      });
    return () => {
      cancelled = true;
    };
  }, [companyID]);

  // A saved program belongs to one company. Switching company drops the
  // selection at once, before the new option list arrives: the delete button
  // would otherwise send the previous company's program id, and the select would
  // show a program the new company does not have.
  const lastCompany = React.useRef(companyID);
  React.useEffect(() => {
    if (lastCompany.current === companyID) return;
    lastCompany.current = companyID;
    if (latest.current.savedProgramID !== 0) {
      onChange({ ...latest.current, savedProgramID: 0 });
    }
  }, [companyID, onChange]);

  const summary = programScopeSummary(preview);

  function patch(next: Partial<ProgramScopeValue>) {
    // Editing the scope detaches the saved program. Submission sends only the
    // saved id when one is set, so keeping it after an edit would create the task
    // from the stored scope instead of the one in the preview.
    const editsScope = "text" in next || "inScope" in next || "outScope" in next || "mode" in next;
    onChange({ ...value, ...next, ...(editsScope ? { savedProgramID: 0 } : {}) });
  }

  function pickProgram(id: number) {
    const program = programs.find((p) => p.id === id);
    if (!program) {
      patch({ savedProgramID: 0 });
      return;
    }
    // Loaded, not edited: set the id directly, because patch() detaches it.
    onChange({
      ...value,
      savedProgramID: program.id,
      mode: "two-boxes",
      text: "",
      inScope: program.in_scope,
      outScope: program.out_scope,
      name: program.name,
      sourceURL: program.source_url,
      save: false,
    });
  }

  async function removeProgram(id: number) {
    // The list is the current company's. An id outside it is another company's
    // program, and the delete request would reach it from here.
    if (
      !programScopeSelectionApplies(
        programs.map((p) => p.id),
        id,
      )
    ) {
      if (latest.current.savedProgramID === id) {
        onChange({ ...latest.current, savedProgramID: 0 });
      }
      return;
    }
    setBusy(true);
    try {
      await http(PROGRAM_SCOPE_PATHS.program(id), { method: "DELETE" });
      setPrograms((current) => current.filter((p) => p.id !== id));
      // Only the deleted program's own reference is cleared: the operator may have
      // selected another one while the request was in flight, and the fields this
      // closure captured belong to the deleted one.
      if (latest.current.savedProgramID === id) {
        onChange({ ...latest.current, savedProgramID: 0 });
      }
    } catch (err) {
      setPreviewError(err instanceof Error ? err.message : t("Could not delete this program"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Field data-invalid={preview.issues.length > 0}>
      <FieldLabel htmlFor="task-program-scope">{t("Program scope (optional)")}</FieldLabel>
      <FieldDescription>
        {t(
          "Paste a bug bounty program's scope. Lines under In scope become task scope, lines under Out of scope become block rules, and nothing is saved until you create the task.",
        )}
      </FieldDescription>

      <div className="flex flex-wrap items-center gap-2">
        <NativeSelect
          size="sm"
          className="w-64"
          value={value.mode}
          disabled={disabled}
          onChange={(e) => patch({ mode: e.target.value as ProgramScopeMode })}
        >
          <NativeSelectOption value="one-box">{t("One box with headings")}</NativeSelectOption>
          <NativeSelectOption value="two-boxes">{t("Two boxes")}</NativeSelectOption>
        </NativeSelect>
        {programs.length > 0 && (
          <NativeSelect
            size="sm"
            className="w-[220px]"
            value={value.savedProgramID}
            disabled={disabled}
            onChange={(e) => pickProgram(Number(e.target.value))}
          >
            <NativeSelectOption value={0}>{t("Load a saved program")}</NativeSelectOption>
            {programs.map((program) => (
              <NativeSelectOption key={program.id} value={program.id}>
                {program.name}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        )}
        {value.savedProgramID > 0 && (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            disabled={disabled ? true : busy}
            onClick={() => removeProgram(value.savedProgramID)}
          >
            {t("Delete saved program")}
          </Button>
        )}
      </div>

      {value.mode === "one-box" ? (
        <Textarea
          id="task-program-scope"
          rows={8}
          value={value.text}
          disabled={disabled}
          aria-invalid={preview.issues.length > 0}
          placeholder={`In scope\n*.example.com\napi.example.com\nOut of scope\nadmin.example.com`}
          className="min-h-36 resize-y font-mono text-sm"
          onChange={(event) => patch({ text: event.target.value })}
        />
      ) : (
        <div className="grid gap-2 md:grid-cols-2">
          <div className="grid gap-1">
            <FieldLabel htmlFor="task-program-scope-in">{t("In scope")}</FieldLabel>
            <Textarea
              id="task-program-scope-in"
              rows={6}
              value={value.inScope}
              disabled={disabled}
              className="min-h-28 resize-y font-mono text-sm"
              placeholder={"*.example.com\napi.example.com"}
              onChange={(event) => patch({ inScope: event.target.value })}
            />
          </div>
          <div className="grid gap-1">
            <FieldLabel htmlFor="task-program-scope-out">{t("Out of scope")}</FieldLabel>
            <Textarea
              id="task-program-scope-out"
              rows={6}
              value={value.outScope}
              disabled={disabled}
              className="min-h-28 resize-y font-mono text-sm"
              placeholder={"admin.example.com\n*.thirdparty.example"}
              onChange={(event) => patch({ outScope: event.target.value })}
            />
          </div>
        </div>
      )}

      {(summary.inScope > 0 || summary.outOfScope > 0) && (
        <div className="flex flex-wrap items-center gap-1.5 text-muted-foreground text-xs">
          <Badge variant="secondary" className="font-mono tabular-nums">
            {t("in scope")} {summary.inScope}
          </Badge>
          <Badge variant="secondary" className="font-mono tabular-nums">
            {t("out of scope")} {summary.outOfScope}
          </Badge>
          {summary.warnings > 0 && (
            <Badge variant="outline" className="font-mono tabular-nums">
              {t("warnings")} {summary.warnings}
            </Badge>
          )}
        </div>
      )}

      {preview.entries.length > 0 && (
        <div className="max-h-64 overflow-auto rounded-md border">
          <table className="w-full text-xs">
            <thead className="bg-muted/50 text-muted-foreground">
              <tr>
                <th className="px-2 py-1 text-start font-medium">{t("Line")}</th>
                <th className="px-2 py-1 text-start font-medium">{t("Pasted")}</th>
                <th className="px-2 py-1 text-start font-medium">{t("Becomes")}</th>
              </tr>
            </thead>
            <tbody>
              {preview.entries.map((entry) => (
                <tr key={`${entry.direction}-${entry.line}-${entry.kind}-${entry.value}`} className="border-t">
                  <td className="whitespace-nowrap px-2 py-1 font-mono tabular-nums">
                    {entry.direction === "in" ? t("in") : t("out")} {entry.line}
                  </td>
                  <td className="px-2 py-1 font-mono break-all">{entry.raw}</td>
                  <td className="px-2 py-1">
                    <span className="font-medium">{t(programScopeEntryKindLabel(entry.kind))}</span>{" "}
                    <span className="font-mono text-muted-foreground break-all">{entry.value}</span>
                    {entry.note ? <span className="block text-muted-foreground">{t(entry.note)}</span> : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {preview.issues.length > 0 && (
        <FieldError>
          {preview.issues.slice(0, 5).map((issue) => (
            <span key={`${issue.section}-${issue.line}-${issue.error}`} className="block">
              {programScopeIssueText(issue)}
            </span>
          ))}
          {preview.issues.length > 5 && (
            <span className="block">{t("{count} more errors", { count: preview.issues.length - 5 })}</span>
          )}
        </FieldError>
      )}

      {preview.warnings.length > 0 && (
        <div className="text-muted-foreground text-xs">
          {preview.warnings.slice(0, 5).map((warning) => (
            <span key={`${warning.section}-${warning.line}-${warning.message}`} className="block">
              {programScopeWarningText(warning)}
            </span>
          ))}
        </div>
      )}

      {previewError && <FieldError>{previewError}</FieldError>}

      {preview.entries.length > 0 && value.savedProgramID === 0 && (
        <div className="flex flex-wrap items-end gap-2">
          <div className="grid gap-1">
            <FieldLabel htmlFor="task-program-scope-name">{t("Save this program as")}</FieldLabel>
            <Input
              id="task-program-scope-name"
              className="w-[220px]"
              value={value.name}
              disabled={disabled}
              placeholder={t("Program name")}
              onChange={(event) => patch({ name: event.target.value, save: event.target.value.trim() !== "" })}
            />
          </div>
          <div className="grid gap-1">
            <FieldLabel htmlFor="task-program-scope-url">{t("Program page (optional)")}</FieldLabel>
            <Input
              id="task-program-scope-url"
              className="w-[280px]"
              value={value.sourceURL}
              disabled={disabled}
              placeholder="https://"
              onChange={(event) => patch({ sourceURL: event.target.value })}
            />
          </div>
        </div>
      )}
    </Field>
  );
}
