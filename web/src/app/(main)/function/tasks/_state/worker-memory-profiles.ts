import { api } from "@/lib/api";

import type { CreateTaskSheetAction } from "./create-task-sheet.reducer";

// A close or a newer probe invalidates both success and failure responses.
export async function loadWorkerMemoryProfiles(
  sequence: { current: number },
  dispatch: (action: CreateTaskSheetAction) => void,
  unavailable: (failed: boolean) => void,
) {
  const seq = ++sequence.current;
  dispatch({ type: "workerMemoryProfilesChecking" });
  // Release the form even if the transport ignores cancellation.
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout>;
  const deadline = new Promise<null>((resolve) => {
    timer = setTimeout(() => {
      controller.abort();
      resolve(null);
    }, 8000);
  });
  const next = await Promise.race([api.workerMemoryProfiles(controller.signal), deadline])
    .catch(() => null)
    .finally(() => clearTimeout(timer));
  if (seq !== sequence.current) return;
  const standard = next?.standard_mib ?? 0;
  const heavy = next?.heavy_mib ?? 0;
  const heavyAvailable =
    next?.heavy_available === true &&
    next.sandbox_required === true &&
    Number.isSafeInteger(standard) &&
    Number.isSafeInteger(heavy) &&
    standard > 0 &&
    heavy > standard &&
    heavy >= 512 &&
    heavy <= 32768;
  dispatch({
    type: "workerMemoryProfilesLoaded",
    heavyAvailable,
    standardMiB: standard,
    heavyMiB: heavy,
  });
  if (!heavyAvailable) unavailable(!next || next.heavy_available === true);
}
