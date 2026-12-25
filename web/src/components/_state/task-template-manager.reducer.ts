import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { setSlice } from "@/lib/reducers/slice";
import type { AssetInterceptRuleInput, TaskCategory, TaskTemplate, TemplateGoal } from "@/lib/types";

export type TemplateDraft = {
  name: string;
  description: string;
  goal: string;
  categoryID: number | null;
  interceptRules: AssetInterceptRuleInput[];
  goals: TemplateGoal[];
};

// TemplateSeed holds the initial values carried over from the creation form when using "Save as template".
export type TemplateSeed = Pick<TemplateDraft, "description" | "goal" | "categoryID" | "interceptRules" | "goals">;

type TemplateRequest = "save" | "delete";

/** Template being edited; `selectedID` null = a new template. */
export type TemplateEditor = {
  selectedID: number | null;
  draft: TemplateDraft;
  /** True once the ordered goal list changed in this editor session. */
  goalsDirty: boolean;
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
  goals: [],
});

export function templateDraft(template: TaskTemplate): TemplateDraft {
  return {
    name: template.name,
    description: template.description,
    goal: template.goal,
    categoryID: template.category_id ?? null,
    interceptRules: template.intercept_rules ?? [],
    goals: template.goals ?? [],
  };
}

export const initialTaskTemplateManagerState: TaskTemplateManagerState = {
  editor: { selectedID: null, draft: emptyDraft(), goalsDirty: false },
  categories: [],
  deleteOpen: false,
  requests: createRequests(["save", "delete"]),
};

function sameGoals(a: TemplateGoal[], b: TemplateGoal[]): boolean {
  if (a === b) return true;
  if (a.length !== b.length) return false;
  return a.every((goal, index) => goal.text === b[index].text && (goal.vulnclass ?? "") === (b[index].vulnclass ?? ""));
}

function edit(state: TaskTemplateManagerState, template: TaskTemplate | null): TaskTemplateManagerState {
  return {
    ...state,
    editor: template
      ? { selectedID: template.id, draft: templateDraft(template), goalsDirty: false }
      : { selectedID: null, draft: emptyDraft(), goalsDirty: false },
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
        const { description, goal, categoryID, interceptRules, goals } = action.seed;
        return {
          ...state,
          editor: {
            selectedID: null,
            draft: { name: "", description, goal, categoryID, interceptRules, goals },
            goalsDirty: false,
          },
        };
      }
      return edit(state, action.templates[0] ?? null);
    case "templateSelected":
      return edit(state, action.template);
    case "newStarted":
      return edit(state, null);
    case "draftChanged": {
      const goalsDirty = state.editor.goalsDirty || Object.hasOwn(action.patch, "goals");
      return {
        ...state,
        editor: { ...state.editor, goalsDirty, draft: { ...state.editor.draft, ...action.patch } },
      };
    }
    case "templateCreated":
    case "templateUpdated": {
      if (state.editor === action.submitted) return edit(state, action.template);
      // Keep in-flight metadata edits, but once the saved goals are the current
      // draft goals clear goalsDirty so a later metadata save does not resend
      // them over concurrent goal edits from another editor. Only clear it when
      // the request actually sent goals: a metadata-only update did not save them.
      const goalsSaved = action.type === "templateCreated" || action.submitted.goalsDirty;
      if (
        goalsSaved &&
        state.editor.selectedID === action.submitted.selectedID &&
        state.editor.goalsDirty &&
        sameGoals(state.editor.draft.goals, action.submitted.draft.goals)
      ) {
        return { ...state, editor: { ...state.editor, goalsDirty: false } };
      }
      return state;
    }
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
