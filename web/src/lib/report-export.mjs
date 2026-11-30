// Helpers for the task report export: the confidentiality notice, the export URL and the
// download file name. Pure functions with no imports, so they run under node --test.

export const REPORT_EXPORT_NOTICE = "The export contains confidential client data, including raw evidence";

export const REPORT_EXPORT_MODES = ["linked", "full"];

// The server name is "artex-task-<id>-report-<timestamp>Z.zip". Anything else is replaced by the fallback,
// so a header value can never put a separator or a ".." into the saved file name.
const SERVER_FILENAME = /^artex-task-\d+-report-\d+Z\.zip$/;

// parseTaskId accepts a positive safe integer, or a digit-only string of one.
function parseTaskId(taskId) {
  let id = NaN;
  if (typeof taskId === "number") id = taskId;
  else if (typeof taskId === "string" && /^\d+$/.test(taskId)) id = Number(taskId);
  if (!Number.isSafeInteger(id) || id <= 0) {
    throw new Error(`invalid task id: ${String(taskId)}`);
  }
  return id;
}

export function reportExportUrl(taskId, mode) {
  const id = parseTaskId(taskId);
  if (!REPORT_EXPORT_MODES.includes(mode)) {
    throw new Error(`invalid report export mode: ${String(mode)}`);
  }
  return `/api/tasks/${id}/report/export?activity=${mode}`;
}

// reportExportFilename returns the server's file name from Content-Disposition when it is well formed,
// otherwise the name built from the task id.
export function reportExportFilename(contentDisposition, taskId) {
  const id = parseTaskId(taskId);
  const fallback = `artex-task-${id}-report.zip`;
  if (typeof contentDisposition !== "string") return fallback;
  const m = /filename=(?:"([^"]*)"|([^;]*))/i.exec(contentDisposition);
  if (!m) return fallback;
  const name = m[1] !== undefined ? m[1] : m[2];
  return SERVER_FILENAME.test(name) ? name : fallback;
}
