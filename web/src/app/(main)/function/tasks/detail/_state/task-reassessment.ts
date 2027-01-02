import type { ReassessmentPlan } from "@/lib/types";

// Coordinates the reassessment card's GET polls and POST requests so an older
// response can never overwrite a newer one (or a task switch). Every GET takes
// a fresh generation at start; every POST bumps both the mutation and request
// generations, and bumps the request generation again when it applies so a GET
// that started before the POST resolved cannot land afterwards.
export type ReassessmentCoordinatorSink = {
  setPlan: (plan: ReassessmentPlan | null) => void;
  setBusy: (busy: boolean) => void;
  setErr: (err: string) => void;
};

export type ReassessmentCoordinator = {
  beginTask: (taskId: string) => void;
  load: (taskId: string, fetchPlan: () => Promise<ReassessmentPlan>) => Promise<void>;
  request: (taskId: string, postPlan: () => Promise<ReassessmentPlan>) => Promise<void>;
};

export function createReassessmentCoordinator(sink: ReassessmentCoordinatorSink): ReassessmentCoordinator {
  let activeTaskId = "";
  let requestGen = 0;
  let mutationGen = 0;

  return {
    beginTask(taskId) {
      activeTaskId = taskId;
      requestGen += 1;
      mutationGen += 1;
      sink.setPlan(null);
      sink.setBusy(false);
      sink.setErr("");
    },
    load(taskId, fetchPlan) {
      const gen = ++requestGen;
      return fetchPlan()
        .then((next) => {
          if (activeTaskId === taskId && requestGen === gen) {
            sink.setErr("");
            sink.setPlan(next);
          }
        })
        .catch((e) => {
          // Keep any previously loaded plan, but never present a failed GET as
          // a successful empty response. A later successful poll clears this.
          if (activeTaskId === taskId && requestGen === gen) {
            sink.setErr((e as Error).message || "Could not load reassessment plan.");
          }
        });
    },
    request(taskId, postPlan) {
      const mutation = ++mutationGen;
      requestGen += 1;
      sink.setBusy(true);
      sink.setErr("");
      return postPlan()
        .then((next) => {
          if (activeTaskId === taskId && mutationGen === mutation) {
            // Invalidate any GET that started before the POST response was applied.
            requestGen += 1;
            sink.setPlan(next);
          }
        })
        .catch((e) => {
          if (activeTaskId === taskId && mutationGen === mutation) sink.setErr((e as Error).message);
        })
        .finally(() => {
          if (activeTaskId === taskId && mutationGen === mutation) sink.setBusy(false);
        });
    },
  };
}
