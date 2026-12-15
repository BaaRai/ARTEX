import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const SRC_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../src");

// Files temporarily exempted from the scan. nav-user.tsx is fixed in open PR
// #1545; remove this entry once that change is merged.
const RESERVED_FILES = new Set(["app/(main)/_components/sidebar/nav-user.tsx"]);

const BANNED_UTILITIES = [
  ["physical margin/padding", /^(ml|mr|pl|pr)-/],
  ["physical text alignment", /^text-(left|right)$/],
  ["physical border side", /^border-[lr](?:-|$)/],
  ["physical corner radius", /^rounded-[lr](?:-|$)/],
  ["physical inset", /^(left|right)-/],
];

const TOKEN = /[^\s"'`{}()]+/g;

function stripComments(source) {
  let inBlock = false;
  return source.split(/\r?\n/).map((raw) => {
    let line = raw;
    if (inBlock) {
      const end = line.indexOf("*/");
      if (end === -1) return "";
      line = line.slice(end + 2);
      inBlock = false;
    }
    let out = "";
    let quote = "";
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (quote) {
        out += ch;
        if (ch === "\\") out += line[++i] ?? "";
        else if (ch === quote) quote = "";
        continue;
      }
      if (ch === '"' || ch === "'" || ch === "`") {
        quote = ch;
        out += ch;
        continue;
      }
      if (ch === "/" && line[i + 1] === "/") break;
      if (ch === "/" && line[i + 1] === "*") {
        const end = line.indexOf("*/", i + 2);
        if (end === -1) {
          inBlock = true;
          break;
        }
        i = end + 1;
        continue;
      }
      out += ch;
    }
    return out;
  });
}

function utilityBase(token) {
  let depth = 0;
  let start = 0;
  for (let i = 0; i < token.length; i++) {
    const ch = token[i];
    if (ch === "[" || ch === "(") depth++;
    else if (ch === "]" || ch === ")") depth = Math.max(0, depth - 1);
    else if (ch === ":" && depth === 0) start = i + 1;
  }
  return token.slice(start).replace(/^[!-]+/, "");
}

function scanSource(source, relPath) {
  if (RESERVED_FILES.has(relPath)) return [];
  const violations = [];
  stripComments(source).forEach((line, index) => {
    for (const token of line.match(TOKEN) ?? []) {
      const base = utilityBase(token);
      const hit = BANNED_UTILITIES.find(([, pattern]) => pattern.test(base));
      if (!hit) continue;
      // Geometry exception: left-1/2 with -translate-x-1/2 centers in both
      // directions and must stay physical.
      if (base === "left-1/2" && line.includes("-translate-x-1/2")) continue;
      violations.push(`${relPath}:${index + 1}: ${token} (${hit[0]})`);
    }
  });
  return violations;
}

function walk(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return walk(full);
    return /\.(ts|tsx|css)$/.test(entry.name) ? [full] : [];
  });
}

test("web source uses logical directional utilities", () => {
  const files = walk(SRC_ROOT);
  assert.ok(files.length > 100, `expected to scan the web source, found ${files.length} files`);
  const violations = files.flatMap((file) => {
    const rel = path.relative(SRC_ROOT, file).split(path.sep).join("/");
    return scanSource(fs.readFileSync(file, "utf8"), rel);
  });
  assert.deepEqual(violations, [], `physical directional utilities found:\n${violations.join("\n")}`);
});

test("logical utility scanner catches variants and ignores safe uses", () => {
  const bad = [
    'className="flex ml-2"',
    'className="hover:-mr-1"',
    'className="text-right md:text-left"',
    'className="border-l-2 rounded-r-lg"',
    'className="data-[side=right]:left-0 rtl:right-4"',
  ].join("\n");
  const found = scanSource(bad, "fixture.tsx");
  assert.equal(found.length, 8, found.join("\n"));

  const safe = [
    "// right-hand panel comment",
    "/* left-side note */",
    'const side = "right";',
    'className="slide-in-from-right-52 left-1/2 -translate-x-1/2"',
    'className="border-s-2 rounded-e-lg text-start ms-2 pe-4"',
  ].join("\n");
  assert.deepEqual(scanSource(safe, "fixture.tsx"), []);
});
