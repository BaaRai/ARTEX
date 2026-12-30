import { selectionReducer } from "@/lib/reducers/selection";
import { setSlice } from "@/lib/reducers/slice";
import { scopeKindSupportsPort } from "@/lib/scope-approval";
import type { FrontierCell, TaskConstraint, TaskGoal, TaskScopeRow } from "@/lib/types";

export type FrontierWaiveEditor = {
  cell: FrontierCell | null;
  reason: string;
};

export type ScopeForm = { kind: TaskScopeRow["kind"]; value: string; port: string };

export type ScopeSection = {
  form: ScopeForm;
};

export type GoalForm = { text: string; vulnclass: string };
export type GoalEditor = GoalForm & { id: string | null };

export type GoalsSection = {
  form: GoalForm;
  editor: GoalEditor;
};

export type ConstraintForm = { text: string; kind: TaskConstraint["kind"] };
export type ConstraintEditor = ConstraintForm & { id: string | null };

export type ConstraintsSection = {
  form: ConstraintForm;
  editor: ConstraintEditor;
};

export type OverviewTabState = {
  /** Intent ids currently re-running ("__all__" means the batch). */
  rerunning: Set<string>;
  scope: ScopeSection;
  goals: GoalsSection;
  constraints: ConstraintsSection;
  frontierWaive: FrontierWaiveEditor;
};

export type OverviewTabAction =
  | { type: "frontierWaiveOpened"; cell: FrontierCell }
  | { type: "frontierWaiveReasonChanged"; reason: string }
  | { type: "frontierWaiveClosed" }
  | { type: "rerunMarked"; key: string; on: boolean }
  // Scope
  | { type: "scopeFormChanged"; patch: Partial<ScopeForm> }
  | { type: "scopeAdded" }
  // Goals
  | { type: "goalFormChanged"; patch: Partial<GoalForm> }
  | { type: "goalAdded" }
  | { type: "goalEditStarted"; goal: TaskGoal }
  | { type: "goalEditorChanged"; patch: Partial<GoalForm> }
  | { type: "goalEditCancelled" }
  // Constraints
  | { type: "constraintFormChanged"; patch: Partial<ConstraintForm> }
  | { type: "constraintAdded" }
  | { type: "constraintEditStarted"; constraint: TaskConstraint }
  | { type: "constraintEditorChanged"; patch: Partial<ConstraintForm> }
  | { type: "constraintEditCancelled" };

const closedGoalEditor: GoalEditor = { id: null, text: "", vulnclass: "" };
const closedConstraintEditor: ConstraintEditor = { id: null, text: "", kind: "deny" };
const closedFrontierWaive: FrontierWaiveEditor = { cell: null, reason: "" };

export const initialOverviewTabState: OverviewTabState = {
  rerunning: new Set(),
  scope: { form: { kind: "root_domain", value: "", port: "" } },
  goals: { form: { text: "", vulnclass: "" }, editor: closedGoalEditor },
  constraints: { form: { text: "", kind: "deny" }, editor: closedConstraintEditor },
  frontierWaive: closedFrontierWaive,
};

export function overviewTabReducer(state: OverviewTabState, action: OverviewTabAction): OverviewTabState {
  switch (action.type) {
    case "frontierWaiveOpened":
      return { ...state, frontierWaive: { cell: action.cell, reason: "" } };
    case "frontierWaiveReasonChanged":
      return { ...state, frontierWaive: { ...state.frontierWaive, reason: action.reason } };
    case "frontierWaiveClosed":
      return { ...state, frontierWaive: closedFrontierWaive };
    case "rerunMarked":
      return setSlice(
        state,
        "rerunning",
        selectionReducer(state.rerunning, { type: "selection/changed", ids: [action.key], selected: action.on }),
      );
    case "scopeFormChanged": {
      const next = { ...state.scope.form, ...action.patch };
      if (!scopeKindSupportsPort(next.kind)) next.port = "";
      return { ...state, scope: { ...state.scope, form: next } };
    }
    case "scopeAdded":
      return { ...state, scope: { ...state.scope, form: { ...state.scope.form, value: "", port: "" } } };

    case "goalFormChanged":
      return { ...state, goals: { ...state.goals, form: { ...state.goals.form, ...action.patch } } };
    case "goalAdded":
      return { ...state, goals: { ...state.goals, form: { text: "", vulnclass: "" } } };
    case "goalEditStarted": {
      const { goal } = action;
      return {
        ...state,
        goals: { ...state.goals, editor: { id: goal.id, text: goal.text, vulnclass: goal.vulnclass ?? "" } },
      };
    }
    case "goalEditorChanged":
      return { ...state, goals: { ...state.goals, editor: { ...state.goals.editor, ...action.patch } } };
    case "goalEditCancelled":
      return { ...state, goals: { ...state.goals, editor: closedGoalEditor } };

    case "constraintFormChanged":
      return { ...state, constraints: { ...state.constraints, form: { ...state.constraints.form, ...action.patch } } };
    case "constraintAdded":
      // The kind selector keeps its value for the next constraint.
      return { ...state, constraints: { ...state.constraints, form: { ...state.constraints.form, text: "" } } };
    case "constraintEditStarted": {
      const { constraint } = action;
      return {
        ...state,
        constraints: {
          ...state.constraints,
          editor: { id: constraint.id, text: constraint.text, kind: constraint.kind },
        },
      };
    }
    case "constraintEditorChanged":
      return {
        ...state,
        constraints: { ...state.constraints, editor: { ...state.constraints.editor, ...action.patch } },
      };
    case "constraintEditCancelled":
      return { ...state, constraints: { ...state.constraints, editor: closedConstraintEditor } };
  }
}
