import {
  cleanProgramScopeLine,
  EMPTY_PROGRAM_SCOPE_PREVIEW,
  normalizeProgramScopePreview,
  PROGRAM_SCOPE_PATHS,
  previewProgramScope,
  programScopeDraft,
  programScopeHeading,
  programScopeIssueText,
  programScopeLineCount,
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
