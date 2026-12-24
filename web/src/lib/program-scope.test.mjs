import assert from "node:assert/strict";
import test from "node:test";

import {
  cleanProgramScopeLine,
  EMPTY_PROGRAM_SCOPE_PREVIEW,
  programScopeDraft,
  programScopeHeading,
  programScopeLineCount,
  programScopeSummary,
  splitProgramScopeText,
} from "./program-scope.ts";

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
  assert.deepEqual(programScopeDraft("two-boxes", { text: "ignored", inScope: "example.com", outScope: "admin.example.com" }), {
    text: "",
    in_scope: "example.com",
    out_scope: "admin.example.com",
  });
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
