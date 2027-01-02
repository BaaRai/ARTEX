import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { setSlice } from "@/lib/reducers/slice";
import type { AssetInterceptRuleInput, TaskCategory, TaskTemplate } from "@/lib/types";

export type TemplateDraft = {
  name: string;
  description: string;
  goal: string;
  categoryID: number | null;
  interceptRules: AssetInterceptRuleInput[];
  /** Task timeout in minutes as typed; empty = the template sets none. */
  timeoutMin: string;
};

// TemplateSeed holds the initial values carried over from the creation form when using "Save as template".
export type TemplateSeed = Pick<TemplateDraft, "description" | "goal" | "categoryID" | "interceptRules" | "timeoutMin">;

type TemplateRequest = "save" | "delete";

/** Template being edited; `selectedID` null = a new template. */
export type TemplateEditor = {
  selectedID: number | null;
  draft: TemplateDraft;
};

export type TaskTemplateManagerState = {
  editor: TemplateEditor;
  categories: TaskCategory[];
  deleteOpen: boolean;
  /** Errors are toasted; only `pending` is used. */
  requests: Requests<TemplateRequest>;
};

export type TaskTemplateManagerAction =
  | RequestAction<TemplateRequest>
  | { type: "managerOpened"; seed: TemplateSeed | null; templates: TaskTemplate[] }
  | { type: "templateSelected"; template: TaskTemplate }
  | { type: "newStarted" }
  | { type: "draftChanged"; patch: Partial<TemplateDraft> }
  | { type: "templateCreated"; template: TaskTemplate; submitted: TemplateEditor }
  | { type: "templateUpdated"; template: TaskTemplate; submitted: TemplateEditor }
  /** `templates` is the list from before the deletion. */
  | { type: "templateDeleted"; id: number; templates: TaskTemplate[] }
  | { type: "categoriesLoaded"; categories: TaskCategory[] }
  | { type: "deleteOpenChanged"; open: boolean };

export const emptyDraft = (): TemplateDraft => ({
  name: "",
  description: "",
  goal: "",
  categoryID: null,
  interceptRules: [],
  timeoutMin: "",
});

/** The server's limit: more minutes do not fit into the seconds column of a task. */
export const MAX_TEMPLATE_TIMEOUT_MINUTES = 35_791_394;

/** Minutes of a typed template timeout; empty = 0 (none), null = not a valid timeout. */
export function parseTemplateTimeout(text: string): number | null {
  const value = text.trim();
  if (value === "") return 0;
  if (!/^\d+$/.test(value) || Number(value) > MAX_TEMPLATE_TIMEOUT_MINUTES) return null;
  return Number(value);
}

/** The form reads 30.0 and 3e1 as 30 minutes, so a template made from it gets "30". Any other text stays as typed. */
function wholeMinutesText(text: string): string {
  const minutes = Number(text);
  return text.trim() !== "" && Number.isInteger(minutes) && minutes >= 0 ? String(minutes) : text;
}

export function templateDraft(template: TaskTemplate): TemplateDraft {
  return {
    name: template.name,
    description: template.description,
    goal: template.goal,
    categoryID: template.category_id ?? null,
    interceptRules: template.intercept_rules ?? [],
    timeoutMin: template.timeout_minutes ? String(template.timeout_minutes) : "",
  };
}

export const initialTaskTemplateManagerState: TaskTemplateManagerState = {
  editor: { selectedID: null, draft: emptyDraft() },
  categories: [],
  deleteOpen: false,
  requests: createRequests(["save", "delete"]),
};

function edit(state: TaskTemplateManagerState, template: TaskTemplate | null): TaskTemplateManagerState {
  return {
    ...state,
    editor: template
      ? { selectedID: template.id, draft: templateDraft(template) }
      : { selectedID: null, draft: emptyDraft() },
  };
}

export function taskTemplateManagerReducer(
  state: TaskTemplateManagerState,
  action: TaskTemplateManagerAction,
): TaskTemplateManagerState {
  if (isRequestAction<TemplateRequest>(action)) {
    return setSlice(state, "requests", requestReducer(state.requests, action));
  }
  switch (action.type) {
    case "managerOpened":
      // Opening with a seed ("Save as template") starts a new template from it; otherwise edit the first template.
      if (action.seed) {
        const { description, goal, categoryID, interceptRules, timeoutMin } = action.seed;
        return {
          ...state,
          editor: {
            selectedID: null,
            draft: {
              name: "",
              description,
              goal,
              categoryID,
              interceptRules,
              timeoutMin: wholeMinutesText(timeoutMin),
            },
          },
        };
      }
      return edit(state, action.templates[0] ?? null);
    case "templateSelected":
      return edit(state, action.template);
    case "newStarted":
      return edit(state, null);
    case "draftChanged":
      return { ...state, editor: { ...state.editor, draft: { ...state.editor.draft, ...action.patch } } };
    case "templateCreated":
    case "templateUpdated":
      return state.editor === action.submitted ? edit(state, action.template) : state;
    case "templateDeleted": {
      const next = action.templates.find((template) => template.id !== action.id) ?? null;
      return { ...edit(state, next), deleteOpen: false };
    }
    case "categoriesLoaded":
      return { ...state, categories: action.categories };
    case "deleteOpenChanged":
      return setSlice(state, "deleteOpen", action.open);
  }
}
