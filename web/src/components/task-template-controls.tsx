"use client";

import * as React from "react";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { LibraryIcon, PlusIcon, SaveIcon, Settings2Icon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import {
  initialTaskTemplateControlsState,
  taskTemplateControlsReducer,
  templateApplyNeedsConfirm,
} from "@/components/_state/task-template-controls.reducer";
import {
  initialTaskTemplateManagerState,
  type TemplateDraft,
  type TemplateSeed,
  taskTemplateManagerReducer,
} from "@/components/_state/task-template-manager.reducer";
import { AssetInterceptRulesEditor } from "@/components/asset-intercept-rules-editor";
import { ReadErrorNotice } from "@/components/read-error-notice";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Combobox,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxInput,
  ComboboxItem,
  ComboboxList,
} from "@/components/ui/combobox";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { refreshQueries, writeQueryData } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import { useFreshRead } from "@/lib/query/use-fresh-read";
import type { AssetInterceptRuleInput, TaskTemplate } from "@/lib/types";
import { cn } from "@/lib/utils";

type TemplateInput = Parameters<typeof api.createTaskTemplate>[0];

const NO_TEMPLATES: TaskTemplate[] = [];

export type TaskTemplateDrafts = {
  newDraft: TemplateDraft | null;
  seedDraft: { key: string; draft: TemplateDraft } | null;
};

interface TaskTemplateManagerProps {
  drafts: React.RefObject<TaskTemplateDrafts>;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  templates: TaskTemplate[];
  fresh: boolean;
  notice: React.ReactNode;
  seed: TemplateSeed | null;
  onCreated: (template: TaskTemplate) => void;
  onUpdated: (template: TaskTemplate) => void;
  onDeleted: (id: number) => void;
}

function TaskTemplateManager({
  drafts,
  open,
  onOpenChange,
  templates,
  fresh,
  notice,
  seed,
  onCreated,
  onUpdated,
  onDeleted,
}: TaskTemplateManagerProps) {
  const [state, dispatch] = React.useReducer(taskTemplateManagerReducer, initialTaskTemplateManagerState);
  const { selectedID, draft } = state.editor;
  const activeSeed = React.useRef("");
  const { deleteOpen } = state;
  const wasOpen = React.useRef(false);

  const categoriesQuery = useQuery({
    queryKey: queryKeys.taskCategories(),
    queryFn: api.taskCategories,
    enabled: open,
  });
  const categories = categoriesQuery.data ?? [];

  React.useEffect(() => {
    if (open && !wasOpen.current) {
      activeSeed.current = seed ? JSON.stringify(seed) : "";
      dispatch({ type: "managerOpened", seed, templates });
      if (seed && drafts.current.seedDraft?.key === activeSeed.current)
        dispatch({ type: "draftChanged", patch: drafts.current.seedDraft.draft });
      if (!seed && drafts.current.newDraft) {
        dispatch({ type: "newStarted" });
        dispatch({ type: "draftChanged", patch: drafts.current.newDraft });
      }
    }
    wasOpen.current = open;
  }, [open, seed, templates, drafts]);

  const stashDraft = () => {
    if (selectedID != null) return;
    if (activeSeed.current) {
      drafts.current.seedDraft = { key: activeSeed.current, draft };
      return;
    }
    drafts.current.newDraft =
      draft.name.trim() ||
      draft.description.trim() ||
      draft.goal.trim() ||
      draft.categoryID != null ||
      draft.interceptRules.length
        ? draft
        : null;
  };
  const changeOpen = (next: boolean) => {
    if (!next) stashDraft();
    onOpenChange(next);
  };

  const selectTemplate = (template: TaskTemplate) => {
    stashDraft();
    activeSeed.current = "";
    dispatch({ type: "templateSelected", template });
  };

  const startNew = () => {
    stashDraft();
    activeSeed.current = "";
    dispatch({ type: "newStarted" });
    if (drafts.current.newDraft) dispatch({ type: "draftChanged", patch: drafts.current.newDraft });
  };

  const saveMutation = useMutation({
    mutationFn: ({
      id,
      input,
    }: {
      id: number | null;
      input: TemplateInput;
      submitted: typeof state.editor;
      submittedSeed: string;
    }) => (id == null ? api.createTaskTemplate(input) : api.updateTaskTemplate(id, input)),
    onSuccess: (template, { id, submitted, submittedSeed }) => {
      if (id == null) {
        if (submittedSeed) {
          if (drafts.current.seedDraft?.key === submittedSeed && drafts.current.seedDraft.draft === submitted.draft)
            drafts.current.seedDraft = null;
        } else if (drafts.current.newDraft === submitted.draft) drafts.current.newDraft = null;
        onCreated(template);
        dispatch({ type: "templateCreated", template, submitted });
        toast.success(t("Template created"));
      } else {
        onUpdated(template);
        dispatch({ type: "templateUpdated", template, submitted });
        toast.success(t("Template updated"));
      }
    },
    onError: (error) => toast.error(t("Save failed: {error}", { error: error.message })),
  });

  const removeMutation = useMutation({
    mutationFn: (id: number) => api.deleteTaskTemplate(id),
    onSuccess: (_, id) => {
      onDeleted(id);
      dispatch({ type: "templateDeleted", id, templates });
      toast.success(t("Template deleted"));
    },
    onError: (error) => toast.error(t("Delete failed: {error}", { error: error.message })),
  });

  const saving = saveMutation.isPending;
  const deleting = removeMutation.isPending;

  function save() {
    if (!fresh) return;
    const input = {
      name: draft.name.trim(),
      description: draft.description.trim(),
      goal: draft.goal.trim(),
      category_id: draft.categoryID,
      intercept_rules: draft.interceptRules
        .map((r) => ({ ...r, pattern: r.pattern.trim() }))
        .filter((r) => r.pattern !== ""),
    };
    if (!input.name || !input.description || !input.goal) {
      toast.error(t("Fill in the template name, description, and goal"));
      return;
    }
    const submitted = state.editor;
    const submittedSeed = activeSeed.current;
    stashDraft();
    saveMutation.mutate({ id: selectedID, input, submitted, submittedSeed });
  }

  function remove() {
    if (selectedID == null || !fresh) return;
    removeMutation.mutate(selectedID);
  }

  let saveLabel = saving ? t("Saving") : t("Save changes");
  if (!saving && selectedID == null) saveLabel = t("Create template");

  return (
    <>
      <Sheet open={open} onOpenChange={changeOpen}>
        <SheetContent className="grid h-full w-full! max-w-none! grid-rows-[auto_minmax(0,1fr)_auto] gap-0 overflow-hidden p-0 sm:w-[48rem]! sm:max-w-[48rem]!">
          <SheetHeader className="border-b px-6 py-5">
            <SheetTitle>{t("Task template management")}</SheetTitle>
            <SheetDescription>
              {t(
                "Templates store the description, goal, category, and task-level intercept/allow rules; edits do not affect already-created tasks.",
              )}
            </SheetDescription>
          </SheetHeader>
          <div className="grid min-h-0 overflow-y-auto lg:grid-cols-[15rem_minmax(0,1fr)] lg:overflow-hidden">
            <div className="flex min-h-0 flex-col border-b p-3 lg:border-e lg:border-b-0">
              <Button type="button" variant="outline" className="w-full" onClick={startNew}>
                <PlusIcon data-icon="inline-start" />
                {t("Create template")}
              </Button>
              {notice && <div className="mt-2">{notice}</div>}
              <ScrollArea className="mt-2 max-h-44 lg:max-h-none lg:flex-1">
                <div className="flex flex-col gap-1 pe-2">
                  {templates.length === 0 && (
                    <p className="px-2 py-6 text-center text-muted-foreground text-sm">{t("No templates yet")}</p>
                  )}
                  {templates.map((template) => (
                    <button
                      key={template.id}
                      type="button"
                      className={cn(
                        "min-w-0 rounded-md px-2.5 py-2 text-start transition-colors",
                        selectedID === template.id ? "bg-accent text-accent-foreground" : "hover:bg-accent/50",
                      )}
                      onClick={() => selectTemplate(template)}
                    >
                      <span className="flex items-center gap-1.5">
                        <span className="truncate font-medium text-sm">{template.name}</span>
                        {template.builtin && (
                          <Badge variant="outline" className="px-1.5 py-0">
                            {t("Built-in")}
                          </Badge>
                        )}
                      </span>
                      <span className="block truncate text-muted-foreground text-xs">{template.description}</span>
                    </button>
                  ))}
                </div>
              </ScrollArea>
            </div>
            <ScrollArea className="min-h-0">
              <FieldGroup className="p-6">
                <Field>
                  <FieldLabel htmlFor="task-template-name">{t("Template name")}</FieldLabel>
                  <Input
                    id="task-template-name"
                    value={draft.name}
                    maxLength={120}
                    placeholder={t("e.g. External web penetration testing")}
                    onChange={(event) => dispatch({ type: "draftChanged", patch: { name: event.target.value } })}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="task-template-description">{t("Description")}</FieldLabel>
                  <Textarea
                    id="task-template-description"
                    className="min-h-28"
                    value={draft.description}
                    placeholder={t("Test target and background")}
                    onChange={(event) => dispatch({ type: "draftChanged", patch: { description: event.target.value } })}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="task-template-goal">{t("Goal")}</FieldLabel>
                  <Textarea
                    id="task-template-goal"
                    className="min-h-28"
                    value={draft.goal}
                    placeholder={t("Goals the task needs to achieve")}
                    onChange={(event) => dispatch({ type: "draftChanged", patch: { goal: event.target.value } })}
                  />
                </Field>
                <Field>
                  <FieldLabel htmlFor="task-template-category">{t("Task category")}</FieldLabel>
                  <NativeSelect
                    id="task-template-category"
                    className="w-full"
                    value={draft.categoryID == null ? "" : String(draft.categoryID)}
                    onChange={(event) =>
                      dispatch({
                        type: "draftChanged",
                        patch: { categoryID: event.target.value === "" ? null : Number(event.target.value) },
                      })
                    }
                  >
                    <NativeSelectOption value="">{t("Uncategorized")}</NativeSelectOption>
                    {categories.map((c) => (
                      <NativeSelectOption key={c.id} value={String(c.id)}>
                        {c.name}
                      </NativeSelectOption>
                    ))}
                  </NativeSelect>
                  {categoriesQuery.isError && (
                    <ReadErrorNotice error={categoriesQuery.error} onRetry={() => void categoriesQuery.refetch()} />
                  )}
                  <FieldDescription>
                    {t("This category is prefilled when the template is applied (still editable).")}
                  </FieldDescription>
                </Field>
                <Field>
                  <FieldLabel>{t("Task-level intercept / allow rules")}</FieldLabel>
                  <AssetInterceptRulesEditor
                    value={draft.interceptRules}
                    onChange={(rules) => dispatch({ type: "draftChanged", patch: { interceptRules: rules } })}
                  />
                  <FieldDescription>
                    {t(
                      "These task-level rules are prefilled when the template is applied (intercept/allow, effective only for new tasks, never global).",
                    )}
                  </FieldDescription>
                </Field>
              </FieldGroup>
            </ScrollArea>
          </div>
          <SheetFooter className="border-t px-6 py-4 sm:flex-row sm:items-center">
            {selectedID != null && (
              <Button
                type="button"
                variant="destructive"
                className="sm:me-auto"
                disabled={!fresh}
                onClick={() => dispatch({ type: "deleteOpenChanged", open: true })}
              >
                <Trash2Icon data-icon="inline-start" />
                {t("Delete template")}
              </Button>
            )}
            <Button type="button" variant="outline" onClick={() => changeOpen(false)}>
              {t("Close")}
            </Button>
            <Button type="button" disabled={saving || !fresh} onClick={save}>
              {saving ? <Spinner data-icon="inline-start" /> : <SaveIcon data-icon="inline-start" />}
              {saveLabel}
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>
      <AlertDialog
        open={deleteOpen}
        onOpenChange={(nextOpen) => dispatch({ type: "deleteOpenChanged", open: nextOpen })}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t('Delete template "{name}"?', { name: draft.name || t("Untitled template") })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t("Tasks already created from this template are not affected.")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          {notice}
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={deleting || !fresh}
              onClick={(event) => {
                event.preventDefault();
                remove();
              }}
            >
              {deleting && <Spinner data-icon="inline-start" />}
              {deleting ? t("Deleting") : t("Delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}

interface TaskTemplateControlsProps {
  drafts: React.RefObject<TaskTemplateDrafts>;
  description: string;
  goal: string;
  categoryID?: number;
  interceptRules?: AssetInterceptRuleInput[];
  selectedTemplateID: number | null;
  onSelectedTemplateIDChange: (id: number | null) => void;
  onApply: (template: TaskTemplate) => void;
  portalContainer?: React.RefObject<HTMLElement | null>;
}

export function TaskTemplateControls({
  drafts,
  description,
  goal,
  categoryID,
  interceptRules,
  selectedTemplateID,
  onSelectedTemplateIDChange,
  onApply,
  portalContainer,
}: TaskTemplateControlsProps) {
  const [state, dispatch] = React.useReducer(taskTemplateControlsReducer, initialTaskTemplateControlsState);
  const { inputValue: templateInputValue, pending } = state.picker;
  const { open: managerOpen, seed: managerSeed } = state.manager;

  const queryClient = useQueryClient();
  const templatesQuery = useQuery({
    queryKey: queryKeys.taskTemplates(),
    queryFn: () => api.taskTemplates(),
  });
  const templates = templatesQuery.data ?? NO_TEMPLATES;
  const pendingTemplate = templates.find((template) => template.id === pending?.id) ?? null;
  const loading = templatesQuery.isPending;
  const templatesFresh = useFreshRead(queryKeys.taskTemplates(), { silent: true });

  const writeTemplates = (update: (items: TaskTemplate[]) => TaskTemplate[]) =>
    void writeQueryData<TaskTemplate[]>(queryClient, queryKeys.taskTemplates(), (items) => items && update(items)).then(
      () => refreshQueries(queryClient, { queryKey: queryKeys.taskTemplates() }),
    );

  const upsertTemplate = (template: TaskTemplate) =>
    writeTemplates((items) => [template, ...items.filter((item) => item.id !== template.id)]);

  const selectedTemplate = React.useMemo(
    () => templates.find((template) => template.id === selectedTemplateID) ?? null,
    [selectedTemplateID, templates],
  );

  React.useEffect(() => {
    dispatch({ type: "inputValueChanged", value: selectedTemplate?.name ?? "" });
  }, [selectedTemplate]);

  const applyTemplate = (template: TaskTemplate) => {
    if (!templatesFresh) return;
    onApply(template);
    onSelectedTemplateIDChange(template.id);
    dispatch({ type: "confirmClosed" });
  };

  const chooseTemplate = (template: TaskTemplate | null) => {
    if (!template) {
      dispatch({ type: "inputValueChanged", value: "" });
      onSelectedTemplateIDChange(null);
      return;
    }
    if (!templatesFresh) return;
    dispatch({ type: "inputValueChanged", value: template.name });
    if (templateApplyNeedsConfirm({ description, goal, categoryID, interceptRules }, template)) {
      dispatch({ type: "confirmRequested", template });
      return;
    }
    applyTemplate(template);
  };

  const deleteTemplate = (id: number) => {
    writeTemplates((items) => items.filter((template) => template.id !== id));
    if (selectedTemplateID === id) onSelectedTemplateIDChange(null);
  };

  let pickerPlaceholder = loading ? t("Loading templates") : t("No task templates yet");
  if (templatesQuery.isError && !templatesQuery.data) {
    pickerPlaceholder = t("Failed to load templates: {error}", { error: templatesQuery.error.message });
  }
  if (!loading && templates.length > 0) pickerPlaceholder = t("Search and select a task template");

  const readError = templatesQuery.isError && (
    <ReadErrorNotice error={templatesQuery.error} onRetry={() => void templatesQuery.refetch()} />
  );

  return (
    <>
      <Field>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <FieldLabel htmlFor="task-template-picker">{t("Task template")}</FieldLabel>
          <div className="flex flex-wrap gap-2">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              disabled={!templatesFresh}
              onClick={() => dispatch({ type: "managerOpened", seed: null })}
            >
              <Settings2Icon data-icon="inline-start" />
              {t("Manage templates")}
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              disabled={!templatesFresh || !description.trim() || !goal.trim()}
              onClick={() =>
                dispatch({
                  type: "managerOpened",
                  seed: {
                    description,
                    goal,
                    categoryID: categoryID ?? null,
                    interceptRules: interceptRules ?? [],
                  },
                })
              }
            >
              <SaveIcon data-icon="inline-start" />
              {t("Save as template")}
            </Button>
          </div>
        </div>
        <Combobox
          items={templates}
          itemToStringLabel={(template) => template.name}
          itemToStringValue={(template) => String(template.id)}
          inputValue={templateInputValue}
          onInputValueChange={(value) => dispatch({ type: "inputValueChanged", value })}
          value={selectedTemplate}
          onValueChange={chooseTemplate}
        >
          <ComboboxInput
            id="task-template-picker"
            className="w-full"
            placeholder={pickerPlaceholder}
            disabled={loading || !templatesFresh || templates.length === 0}
            showClear
          />
          <ComboboxContent portalContainer={portalContainer}>
            <ComboboxEmpty>{t("No matching templates")}</ComboboxEmpty>
            <ComboboxList>
              {(template) => (
                <ComboboxItem key={template.id} value={template}>
                  <LibraryIcon />
                  <div className="min-w-0 flex-1">
                    <p className="flex items-center gap-1.5">
                      <span className="truncate font-medium text-sm">{template.name}</span>
                      {template.builtin && (
                        <Badge variant="outline" className="px-1.5 py-0">
                          {t("Built-in")}
                        </Badge>
                      )}
                    </p>
                    {template.description && (
                      <p className="truncate text-muted-foreground text-xs">{template.description}</p>
                    )}
                  </div>
                </ComboboxItem>
              )}
            </ComboboxList>
          </ComboboxContent>
        </Combobox>
        {readError}
        <FieldDescription>
          {t(
            "Selecting copies the template's description, goal, category, and task-level rules; no link to the template is kept.",
          )}
        </FieldDescription>
      </Field>

      <AlertDialog
        open={pendingTemplate != null}
        onOpenChange={(open) => {
          if (open) return;
          dispatch({ type: "confirmDismissed", inputValue: selectedTemplate?.name ?? "" });
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('Use template "{name}"?', { name: pendingTemplate?.name ?? "" })}</AlertDialogTitle>
            <AlertDialogDescription>
              {t(
                "The description, goal, category, and task-level rules already filled in will be replaced by the template's saved values. Built-in templates are seeded without rules: if the template's saved rule list is empty, any allow or block rules entered will be removed. Review the rules after selecting.",
              )}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              disabled={!templatesFresh || templatesQuery.isFetching}
              onClick={() => pendingTemplate && applyTemplate(pendingTemplate)}
            >
              {t("Overwrite and use")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <TaskTemplateManager
        drafts={drafts}
        open={managerOpen}
        onOpenChange={(open) => dispatch({ type: "managerOpenChanged", open })}
        templates={templates}
        fresh={templatesFresh}
        notice={readError}
        seed={managerSeed}
        onCreated={upsertTemplate}
        onUpdated={upsertTemplate}
        onDeleted={deleteTemplate}
      />
    </>
  );
}
