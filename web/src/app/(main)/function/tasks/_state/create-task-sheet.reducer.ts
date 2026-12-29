import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { setSlice } from "@/lib/reducers/slice";
import type {
  AssetInterceptRuleInput,
  Company,
  CoverageProfile,
  LLMProfile,
  TaskCredentialInput,
  TaskMode,
} from "@/lib/types";

// UPLOAD_MARKER labels the auto-appended block of uploaded-file paths inside the task
// description, so re-uploads append under the same block instead of adding a new header.
const UPLOAD_MARKER = "[Uploaded Files (Absolute Paths)]";

// appendUploads folds newly-uploaded files' ABSOLUTE paths into the description as a
// Read/Bash-friendly manifest — the worker opens them by path. Keeps one marked block:
// first upload adds the header, later uploads append bullets under it. Each file comes
// in as an already-rendered "- <path> (<size>)" line, so this file needs no formatter.
export function appendUploads(desc: string, lines: string[]): string {
  const bullets = lines.join("\n");
  if (desc.includes(UPLOAD_MARKER)) {
    return `${desc.replace(/\s*$/, "")}\n${bullets}\n`;
  }
  const head = desc.trim() ? `${desc.replace(/\s*$/, "")}\n\n` : "";
  return `${head}${UPLOAD_MARKER} worker can open them by path with Read/Bash:\n${bullets}\n`;
}

// parseBudgetInput reads a per-task budget field. Blank or 0 inherits the server
// cap (returns 0). Any other value must be a safe non-negative integer; fractions,
// negatives, exponents and values past Number.MAX_SAFE_INTEGER return null so the
// caller can reject them instead of submitting a rounded or clamped number.
export function parseBudgetInput(raw: string): number | null {
  const text = raw.trim();
  if (text === "") return 0;
  if (!/^\d+$/.test(text)) return null;
  const value = Number(text);
  return Number.isSafeInteger(value) ? value : null;
}

export type CreateTaskForm = {
  name: string;
  categoryID: number | undefined;
  description: string;
  goal: string;
  selectedTemplateID: number | null;
  sourceTaskIDs: string[];
  companyIDs: number[];
  llmProfileIDs: string[];
  llmRotate: boolean;
  /** Task-level timeout (minutes); empty/0 = no limit. */
  timeoutMin: string;
  /** Per-task run budget (tokens). Blank or zero inherits the server limit. A positive value can only lower it. */
  budgetTokens: string;
  /** Per-task run budget (turns). Blank or zero inherits the server limit. A positive value can only lower it. */
  budgetTurns: string;
  /** Planner heartbeat (minutes); default 10, minimum 10 (matching the backend). */
  heartbeatMin: string;
  /** Dispatch a seed intent at creation so the worker starts without waiting for the first planner round; off by default, standard plan-then-execute. */
  seedFirstIntent: boolean;
  /** Asset coverage feature; on by default. Off = no coverage computed/displayed, no scope accumulation, scope-related tools hidden (company links unaffected). */
  coverageEnabled: boolean;
  /** Execution mode: "goal" (default) stops once goals are proven; "coverage" exhausts the surface x risk frontier; "ctf" is the goal mode for an isolated lab. */
  taskMode: TaskMode;
  /** Worker memory profile; heavy is only selectable when the runner advertises it. */
  workerMemoryProfile: "standard" | "heavy";
  /** Curated risk-class profile used when taskMode is "coverage". */
  coverageProfile: CoverageProfile;
  /** Task-level asset intercept rules (this task only, never entering the global table). */
  interceptRules: AssetInterceptRuleInput[];
  /**
   * Target gate: the switch that decides whether the block rules above are matched against outbound network
   * targets at all. "auto" sends nothing, so the backend keeps its default (on for scoped tasks, off otherwise).
   */
  targetGateMode: "auto" | "on" | "off";
  /** Turbo mode: approvals of this task are accepted automatically; on by default. */
  turbo: boolean;
  /** Test accounts declared at creation (#3); an empty password = the agent registers that account and records it. */
  credentials: TaskCredentialInput[];
};

export type CreateTaskOptions = {
  profiles: LLMProfile[];
  companies: Company[];
  workerMemoryProfiles: {
    heavyAvailable: boolean;
    standardMiB?: number;
    heavyMiB?: number;
  };
};

/** File upload (method 1): files are staged under drafts/<draftId>/uploads/ before the task is created. */
export type CreateTaskUpload = {
  count: number;
};

export type CreateTaskRequest = "upload" | "create";

export type CreateTaskSheetState = {
  open: boolean;
  form: CreateTaskForm;
  options: CreateTaskOptions;
  upload: CreateTaskUpload;
  requests: Requests<CreateTaskRequest>;
};

export type CreateTaskTemplate = Pick<CreateTaskForm, "description" | "goal" | "categoryID" | "interceptRules">;

export type CreateTaskSheetAction =
  | RequestAction<CreateTaskRequest>
  | { type: "openChanged"; open: boolean }
  | { type: "formFieldChanged"; patch: Partial<CreateTaskForm> }
  | { type: "templateApplied"; template: CreateTaskTemplate }
  | { type: "credentialAdded" }
  | { type: "credentialChanged"; index: number; patch: Partial<TaskCredentialInput> }
  | { type: "credentialRemoved"; index: number }
  | { type: "profilesLoaded"; profiles: LLMProfile[] }
  | { type: "companiesLoaded"; companies: Company[] }
  | { type: "workerMemoryProfilesChecking" }
  | {
      type: "workerMemoryProfilesLoaded";
      heavyAvailable: boolean;
      standardMiB?: number;
      heavyMiB?: number;
    }
  | { type: "filesUploaded"; manifestLines: string[] }
  | { type: "taskCreated"; submitted: CreateTaskForm; reopened?: boolean };

export const initialCreateTaskForm: CreateTaskForm = {
  name: "",
  categoryID: undefined,
  description: "",
  goal: "",
  selectedTemplateID: null,
  sourceTaskIDs: [],
  companyIDs: [],
  llmProfileIDs: [],
  llmRotate: false,
  timeoutMin: "",
  budgetTokens: "",
  budgetTurns: "",
  heartbeatMin: "10",
  seedFirstIntent: false,
  coverageEnabled: true,
  taskMode: "goal",
  workerMemoryProfile: "standard",
  coverageProfile: "web_api",
  interceptRules: [],
  targetGateMode: "auto",
  turbo: true,
  credentials: [],
};

export const initialCreateTaskSheetState: CreateTaskSheetState = {
  open: false,
  form: initialCreateTaskForm,
  options: { profiles: [], companies: [], workerMemoryProfiles: { heavyAvailable: false } },
  upload: { count: 0 },
  requests: createRequests(["upload", "create"]),
};

function withForm(state: CreateTaskSheetState, patch: Partial<CreateTaskForm>): CreateTaskSheetState {
  return { ...state, form: { ...state.form, ...patch } };
}

export function createTaskSheetReducer(
  state: CreateTaskSheetState,
  action: CreateTaskSheetAction,
): CreateTaskSheetState {
  if (isRequestAction<CreateTaskRequest>(action))
    return setSlice(state, "requests", requestReducer(state.requests, action));
  switch (action.type) {
    case "openChanged":
      if (action.open === state.open) return state;
      // Keep the draft choice, but wait for this opening's capability check.
      return {
        ...state,
        open: action.open,
        options: { ...state.options, workerMemoryProfiles: { heavyAvailable: false } },
      };
    case "formFieldChanged": {
      const next = { ...state.form, ...action.patch };
      if (action.patch.taskMode === "coverage") {
        next.coverageEnabled = true;
      } else if (action.patch.taskMode === "ctf") {
        next.coverageEnabled = false; // same default as the backend; it can be switched back on
      } else if (action.patch.taskMode === "goal" && state.form.taskMode === "ctf") {
        next.coverageEnabled = initialCreateTaskForm.coverageEnabled;
      } else if (action.patch.coverageEnabled === false && next.taskMode === "coverage") {
        next.taskMode = "goal";
      }
      if (action.patch.workerMemoryProfile === "heavy" && !state.options.workerMemoryProfiles.heavyAvailable) {
        next.workerMemoryProfile = "standard";
      }
      return { ...state, form: next };
    }
    case "templateApplied":
      // A template replaces the description, so the uploaded-files note no longer applies.
      return { ...withForm(state, action.template), upload: { ...state.upload, count: 0 } };
    case "credentialAdded":
      return withForm(state, {
        credentials: [...state.form.credentials, { domain: "", username: "", password: "", note: "" }],
      });
    case "credentialChanged":
      return withForm(state, {
        credentials: state.form.credentials.map((credential, i) =>
          i === action.index ? { ...credential, ...action.patch } : credential,
        ),
      });
    case "credentialRemoved":
      return withForm(state, { credentials: state.form.credentials.filter((_, i) => i !== action.index) });
    case "profilesLoaded":
      return { ...state, options: { ...state.options, profiles: action.profiles } };
    case "companiesLoaded":
      return { ...state, options: { ...state.options, companies: action.companies } };
    case "workerMemoryProfilesChecking":
      return {
        ...state,
        options: { ...state.options, workerMemoryProfiles: { heavyAvailable: false } },
      };
    case "workerMemoryProfilesLoaded": {
      const workerMemoryProfiles = {
        heavyAvailable: action.heavyAvailable,
        standardMiB: action.standardMiB,
        heavyMiB: action.heavyMiB,
      };
      const form =
        state.form.workerMemoryProfile === "heavy" && !action.heavyAvailable
          ? { ...state.form, workerMemoryProfile: "standard" as const }
          : state.form;
      return { ...state, form, options: { ...state.options, workerMemoryProfiles } };
    }
    case "filesUploaded":
      return {
        ...withForm(state, { description: appendUploads(state.form.description, action.manifestLines) }),
        upload: { ...state.upload, count: state.upload.count + action.manifestLines.length },
      };
    case "taskCreated":
      // The picker is disabled during creation. Only a capability refresh can
      // downgrade Heavy. Compare the remaining values so undone edits clear too.
      if (state.form !== action.submitted) {
        const submitted =
          action.submitted.workerMemoryProfile === "heavy"
            ? { ...action.submitted, workerMemoryProfile: state.form.workerMemoryProfile }
            : action.submitted;
        if (JSON.stringify(state.form) !== JSON.stringify(submitted)) return state;
      }
      return {
        ...state,
        open: action.reopened ? state.open : false,
        form: initialCreateTaskForm,
        upload: { ...state.upload, count: 0 },
      };
  }
}
