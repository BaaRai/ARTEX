import {
  cleanProgramScopeLine,
  EMPTY_PROGRAM_SCOPE_PREVIEW,
  MAX_PROGRAM_SCOPE_LINES,
  MAX_PROGRAM_SCOPE_TEXT_BYTES,
  normalizeProgramScopePreview,
  PROGRAM_SCOPE_PATHS,
  previewProgramScope,
  programScopeDraft,
  programScopeHeading,
  programScopeIssueText,
  programScopeLineCount,
  programScopeSelectionApplies,
  programScopeSummary,
  programScopeWarningText,
  splitProgramScopeText,
} from "./program-scope.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("a pasted page splits on its headings", () => {
  const text = ["In scope", "- *.example.com", "Out of scope:", "- admin.example.com"].join("\n");
  const { inScope, outScope, found } = splitProgramScopeText(text);
  assert.equal(found, true);
  assert.deepEqual(inScope.split("\n"), ["- *.example.com"]);
  assert.deepEqual(outScope.split("\n"), ["- admin.example.com"]);
});

test("a box without headings is reported, not guessed", () => {
  assert.equal(splitProgramScopeText("example.com").found, false);
});

test("markdown headings and parentheticals are headings", () => {
  assert.equal(programScopeHeading("## In scope"), "in");
  assert.equal(programScopeHeading("**Out of scope**"), "out");
  assert.equal(programScopeHeading("In scope (domains)"), "in");
  assert.equal(programScopeHeading("example.com"), null);
});

test("bullets and list numbers are dropped", () => {
  assert.equal(cleanProgramScopeLine("- example.com"), "example.com");
  assert.equal(cleanProgramScopeLine("2) example.com;"), "example.com");
  assert.equal(cleanProgramScopeLine("• example.com ,"), "example.com");
});

test("a wildcard keeps its star", () => {
  assert.equal(cleanProgramScopeLine("- *.example.com"), "*.example.com");
  assert.equal(cleanProgramScopeLine("10) *.example.com"), "*.example.com");
});

test("an address keeps its first octet", () => {
  assert.equal(cleanProgramScopeLine("1.2.3.4"), "1.2.3.4");
  assert.equal(cleanProgramScopeLine("2024. report.example"), "2024. report.example");
});

test("line count ignores blank and decoration-only lines", () => {
  assert.equal(programScopeLineCount("example.com\n\n- \napi.example.com"), 2);
});

test("one box travels unchanged, two boxes travel split", () => {
  assert.deepEqual(programScopeDraft("one-box", { text: "In scope\nexample.com", inScope: "x", outScope: "y" }), {
    text: "In scope\nexample.com",
    in_scope: "",
    out_scope: "",
  });
  assert.deepEqual(
    programScopeDraft("two-boxes", { text: "ignored", inScope: "example.com", outScope: "admin.example.com" }),
    {
      text: "",
      in_scope: "example.com",
      out_scope: "admin.example.com",
    },
  );
});

test("the summary counts what the preview holds", () => {
  assert.deepEqual(
    programScopeSummary({
      entries: [],
      issues: [{ line: 2, raw: "x", error: "not a host" }],
      warnings: [],
      in_scope_count: 3,
      out_scope_count: 1,
    }),
    { inScope: 3, outOfScope: 1, issues: 1, warnings: 0 },
  );
});

test("a missing or empty preview summarises as zeros", () => {
  const zeros = { inScope: 0, outOfScope: 0, issues: 0, warnings: 0 };
  // http() hands back undefined for a 204 or an empty body.
  assert.deepEqual(programScopeSummary(undefined), zeros);
  assert.deepEqual(programScopeSummary(EMPTY_PROGRAM_SCOPE_PREVIEW), zeros);
});

test("a partial preview body summarises without throwing", () => {
  const zeros = { inScope: 0, outOfScope: 0, issues: 0, warnings: 0 };
  // The mock layer answers an unmatched route with {}, which is truthy.
  assert.deepEqual(programScopeSummary({}), zeros);
  assert.deepEqual(programScopeSummary({ issues: [{ line: 1, raw: "x", error: "not a host" }] }), {
    ...zeros,
    issues: 1,
  });
});

test("normalize fills a partial body instead of trusting its shape", () => {
  const full = { entries: [], issues: [], warnings: [], in_scope_count: 0, out_scope_count: 0 };
  assert.deepEqual(normalizeProgramScopePreview({}), full);
  assert.deepEqual(normalizeProgramScopePreview(undefined), full);
  const withEntries = normalizeProgramScopePreview({
    entries: [
      { direction: "in", line: 1, raw: "example.com", kind: "root_domain", value: "example.com" },
      { direction: "out", line: 1, raw: "admin.example.com", kind: "exact_domain", value: "admin.example.com" },
    ],
  });
  assert.equal(withEntries.in_scope_count, 1);
  assert.equal(withEntries.out_scope_count, 1);
});

test("the demo preview maps a pasted page the way the server does", () => {
  const preview = previewProgramScope({
    text: "In scope\n- *.example.com\n- api.example.org\nOut of scope\n- admin.example.com\n- *.thirdparty.example",
    in_scope: "",
    out_scope: "",
  });
  assert.deepEqual(
    preview.entries.map((entry) => `${entry.direction}:${entry.kind}:${entry.value}`),
    [
      "in:root_domain:example.com",
      "in:subdomain:api.example.org",
      "out:exact_domain:admin.example.com",
      "out:domain_suffix:thirdparty.example",
    ],
  );
  assert.equal(preview.in_scope_count, 2);
  assert.equal(preview.out_scope_count, 2);
  assert.equal(preview.issues.length, 0);
});

test("the scope endpoints do not carry the api prefix", () => {
  // apiFetch requests "/api" + path, so a path that carries the prefix itself
  // becomes /api/api/... and 404s against the router.
  const paths = [PROGRAM_SCOPE_PATHS.preview, PROGRAM_SCOPE_PATHS.programs, PROGRAM_SCOPE_PATHS.program(7)];
  for (const path of paths) {
    assert.equal(path.startsWith("/api"), false, `${path} must not start with /api`);
    assert.equal(path.startsWith("/program-scope"), true, `${path} must be a program scope route`);
  }
  assert.equal(PROGRAM_SCOPE_PATHS.program(7), "/program-scopes/7");
});

test("issue and warning sentences name the section, as the server does", () => {
  // The Go side composes the same sentence in ProgramScopeIssue.Text and
  // ProgramScopeWarning.Text; the two must read alike.
  assert.equal(
    programScopeIssueText({ section: "in", line: 4, raw: "x", error: "not a domain, IP, CIDR or URL" }),
    "In scope line 4: not a domain, IP, CIDR or URL",
  );
  assert.equal(
    programScopeWarningText({ section: "out", line: 2, raw: "x", message: "duplicate of line 1" }),
    "Out of scope line 2: duplicate of line 1",
  );
  // A message with no line number, such as a whole-box size problem, is unchanged.
  assert.equal(
    programScopeIssueText({ section: "in", line: 0, raw: "", error: "the list is too large" }),
    "the list is too large",
  );
});

test("the demo preview reports which section a bad line came from", () => {
  const preview = previewProgramScope({
    text: "In scope\nexample.com\nOut of scope\nnot a host",
    in_scope: "",
    out_scope: "",
  });
  assert.equal(preview.issues.length, 1);
  // Numbering restarts in each box, which is why the section has to be named.
  assert.equal(programScopeIssueText(preview.issues[0]).startsWith("Out of scope line 1: "), true);
});

// The findings from review: the demo preview must answer what the server answers.
test("a box with no heading is refused instead of shown as an empty scope", () => {
  const preview = previewProgramScope({ text: "example.com", in_scope: "", out_scope: "" });
  assert.equal(preview.entries.length, 0);
  assert.equal(preview.issues.length, 1);
  assert.match(preview.issues[0].error, /heading/);
});

test("the preview applies the server's line and box caps", () => {
  const many = Array.from({ length: MAX_PROGRAM_SCOPE_LINES + 1 }, (_, i) => `h${i}.example.com`).join("\n");
  const over = previewProgramScope({ text: "", in_scope: many, out_scope: "" });
  assert.equal(
    over.issues.some((issue) => /more than 500 lines/.test(issue.error)),
    true,
  );
  const huge = previewProgramScope({
    text: "",
    in_scope: "a".repeat(MAX_PROGRAM_SCOPE_TEXT_BYTES + 1),
    out_scope: "",
  });
  assert.equal(
    huge.issues.some((issue) => /larger than/.test(issue.error)),
    true,
  );
});

test("the preview reports the conflicts the server reports", () => {
  const preview = previewProgramScope({
    text: "",
    in_scope: "example.com",
    out_scope: "example.com",
  });
  assert.equal(
    preview.warnings.some((warning) => /puts example.com in scope and line 1 blocks it/.test(warning.message)),
    true,
  );
});

test("a wildcard survives a scheme and keeps the host it was written on", () => {
  const preview = previewProgramScope({
    text: "",
    in_scope: "https://*.example.com/path",
    out_scope: "*.api.example.com",
  });
  const inEntry = preview.entries.find((entry) => entry.direction === "in");
  assert.equal(inEntry.kind, "root_domain");
  assert.equal(inEntry.value, "example.com");
  const outEntry = preview.entries.find((entry) => entry.direction === "out");
  assert.equal(outEntry.kind, "domain_suffix");
  assert.equal(outEntry.value, "api.example.com");
});

test("the preview refuses the addresses the server refuses and takes IPv6", () => {
  const bad = previewProgramScope({ text: "", in_scope: "999.999.999.999\n192.0.2.0/99\n10.0.0.0/8", out_scope: "" });
  assert.equal(bad.issues.length, 3);
  const good = previewProgramScope({ text: "", in_scope: "2001:db8::1", out_scope: "" });
  assert.equal(good.issues.length, 0);
  assert.equal(good.entries[0].kind, "ip");
  assert.equal(good.entries[0].value, "2001:db8::1/128");
});

test("a three-label registrable domain is a root domain, as the server reads it", () => {
  const preview = previewProgramScope({ text: "", in_scope: "example.co.uk", out_scope: "example.co.uk" });
  assert.equal(preview.entries[0].kind, "root_domain");
  assert.equal(preview.entries[1].kind, "domain_suffix");
  const host = previewProgramScope({ text: "", in_scope: "api.example.co.uk", out_scope: "" });
  assert.equal(host.entries[0].kind, "subdomain");
});

// The server reports a line that sits above the first heading; the mirror used
// to drop it, so the demo accepted a paste the real form refuses and scoped the
// task by less than the operator pasted.
test("a line above the first heading is reported, not dropped", () => {
  const preview = previewProgramScope({
    text: "example.com\nOut of scope\nadmin.example.com",
    in_scope: "",
    out_scope: "",
  });
  assert.equal(preview.entries.length, 1);
  assert.equal(preview.entries[0].direction, "out");
  assert.equal(preview.issues.length, 1);
  assert.equal(preview.issues[0].line, 1);
  assert.equal(preview.issues[0].raw, "example.com");
  assert.match(programScopeIssueText(preview.issues[0]), /above the first heading/);
});

// A saved program belongs to one company. After a company switch the selection
// still holds the previous company's id, and acting on it from here would delete
// a program the operator never selected on this page.
test("a selection from the previous company does not apply to the new options", () => {
  assert.equal(programScopeSelectionApplies([222], 111), false);
  assert.equal(programScopeSelectionApplies([], 111), false);
});

test("a selection the current options contain still applies", () => {
  assert.equal(programScopeSelectionApplies([111, 222], 222), true);
});

test("no selection never applies", () => {
  assert.equal(programScopeSelectionApplies([111], 0), false);
  assert.equal(programScopeSelectionApplies([111], -1), false);
});
