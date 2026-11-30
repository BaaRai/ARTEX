import { REPORT_EXPORT_MODES, REPORT_EXPORT_NOTICE, reportExportFilename, reportExportUrl } from "./report-export.mjs";
import assert from "node:assert/strict";
import test from "node:test";

test("the confidentiality notice is the exact agreed sentence", () => {
  assert.equal(REPORT_EXPORT_NOTICE, "The export contains confidential client data, including raw evidence");
});

test("the export modes offered in the UI are linked and full", () => {
  assert.deepEqual(REPORT_EXPORT_MODES, ["linked", "full"]);
});

test("reportExportUrl builds the report export path for a task id and mode", () => {
  assert.equal(reportExportUrl(5, "linked"), "/api/tasks/5/report/export?activity=linked");
  assert.equal(reportExportUrl(5, "full"), "/api/tasks/5/report/export?activity=full");
});

test("reportExportUrl accepts a digit-only string task id", () => {
  assert.equal(reportExportUrl("42", "full"), "/api/tasks/42/report/export?activity=full");
});

test("reportExportUrl accepts the largest safe integer id", () => {
  assert.equal(
    reportExportUrl(Number.MAX_SAFE_INTEGER, "linked"),
    `/api/tasks/${Number.MAX_SAFE_INTEGER}/report/export?activity=linked`,
  );
});

test("reportExportUrl rejects task ids that are not positive safe integers", () => {
  const bad = [
    0,
    -1,
    1.5,
    NaN,
    Infinity,
    Number.MAX_SAFE_INTEGER + 1,
    "",
    "0",
    "-3",
    "1.5",
    "1e3",
    "12x",
    " 7",
    "7/../8",
    null,
    undefined,
    {},
    [],
    true,
  ];
  for (const id of bad) {
    assert.throws(() => reportExportUrl(id, "linked"), undefined, `id ${String(id)} must throw`);
  }
});

test("reportExportUrl rejects modes outside the offered list", () => {
  for (const mode of ["none", "csv", "", "LINKED", "linked&x=1", undefined, null]) {
    assert.throws(() => reportExportUrl(5, mode), undefined, `mode ${String(mode)} must throw`);
  }
});

test("reportExportFilename returns a quoted server filename that matches the pattern", () => {
  const disp = 'attachment; filename="artex-task-5-report-20261130-150405Z.zip"';
  assert.equal(reportExportFilename(disp, 5), "artex-task-5-report-20261130-150405Z.zip");
});

test("reportExportFilename returns a plain unquoted server filename that matches the pattern", () => {
  const disp = "attachment; filename=artex-task-5-report-20261130-150405Z.zip";
  assert.equal(reportExportFilename(disp, 5), "artex-task-5-report-20261130-150405Z.zip");
});

test("reportExportFilename falls back when the header is missing or empty", () => {
  assert.equal(reportExportFilename(null, 7), "artex-task-7-report.zip");
  assert.equal(reportExportFilename(undefined, 7), "artex-task-7-report.zip");
  assert.equal(reportExportFilename("", 7), "artex-task-7-report.zip");
  assert.equal(reportExportFilename("attachment", 7), "artex-task-7-report.zip");
});

test("reportExportFilename falls back when the name does not match the pattern", () => {
  const names = [
    "findings.zip",
    "artex-task-5-report-20261130-150405Z.zip.exe",
    "artex-task-5-report-20261130150405.zip",
    "artex-task-5-report-20261130150405Z.zip",
    "artex-task-5-report-2026113-150405Z.zip",
    "artex-task-x-report-1Z.zip",
    "artex-task-5-report-1Z.zip ",
    "evil.html",
  ];
  for (const name of names) {
    const disp = `attachment; filename="${name}"`;
    assert.equal(reportExportFilename(disp, 5), "artex-task-5-report.zip", name);
  }
});

test("reportExportFilename never returns a path with separators or traversal", () => {
  const names = [
    "artex-task-5-report-1Z.zip/../../x",
    "../artex-task-5-report-1Z.zip",
    "artex-task-5-report-1Z..zip",
    "artex-task-5-report-1Z.zip\\..\\x",
    "/artex-task-5-report-1Z.zip",
  ];
  for (const name of names) {
    const disp = `attachment; filename="${name}"`;
    const out = reportExportFilename(disp, 5);
    assert.ok(!/[/\\]/.test(out) && !out.includes(".."), `unsafe output for ${name}: ${out}`);
    assert.equal(out, "artex-task-5-report.zip", name);
  }
});

test("reportExportFilename uses the digit-only task id in the fallback name", () => {
  assert.equal(reportExportFilename(null, "42"), "artex-task-42-report.zip");
});

test("reportExportFilename refuses a task id that could leak into the file name", () => {
  assert.throws(() => reportExportFilename(null, "../x"), undefined);
  assert.throws(() => reportExportFilename(null, 0), undefined);
});
