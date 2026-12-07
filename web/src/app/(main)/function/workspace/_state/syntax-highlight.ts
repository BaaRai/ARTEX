// Lightweight, zero-dependency syntax tokenizer for the workspace file preview.
// Produces flat token spans per line so large files stay fast and work identically
// in browser rendering and Node.js unit tests.

export type SyntaxLanguage =
  | "json"
  | "html"
  | "python"
  | "javascript"
  | "php"
  | "css"
  | "shell"
  | "sql"
  | "yaml"
  | "go"
  | "rust"
  | "c"
  | "java"
  | "ruby"
  | "plain";

export type SyntaxTokenKind =
  | "plain"
  | "comment"
  | "keyword"
  | "string"
  | "number"
  | "boolean"
  | "property"
  | "tag"
  | "variable"
  | "function"
  | "type"
  | "operator"
  | "punctuation";

export interface SyntaxToken {
  kind: SyntaxTokenKind;
  text: string;
}

const EXTENSION_TO_LANG: Record<string, SyntaxLanguage> = {
  json: "json",
  jsonl: "json",
  ndjson: "json",
  har: "json",
  html: "html",
  htm: "html",
  xhtml: "html",
  xml: "html",
  svg: "html",
  vue: "html",
  py: "python",
  pyw: "python",
  pyi: "python",
  js: "javascript",
  mjs: "javascript",
  cjs: "javascript",
  jsx: "javascript",
  ts: "javascript",
  mts: "javascript",
  cts: "javascript",
  tsx: "javascript",
  php: "php",
  phtml: "php",
  css: "css",
  scss: "css",
  less: "css",
  sh: "shell",
  bash: "shell",
  zsh: "shell",
  fish: "shell",
  ps1: "shell",
  env: "shell",
  ini: "shell",
  conf: "shell",
  cfg: "shell",
  properties: "shell",
  sql: "sql",
  yml: "yaml",
  yaml: "yaml",
  toml: "yaml",
  go: "go",
  rs: "rust",
  c: "c",
  h: "c",
  cc: "c",
  cpp: "c",
  cxx: "c",
  hpp: "c",
  cs: "java",
  java: "java",
  kt: "java",
  kts: "java",
  rb: "ruby",
};

const LANGUAGE_LABELS: Record<SyntaxLanguage, string> = {
  json: "JSON",
  html: "HTML / XML",
  python: "Python",
  javascript: "JS / TS",
  php: "PHP",
  css: "CSS",
  shell: "Shell",
  sql: "SQL",
  yaml: "YAML / TOML",
  go: "Go",
  rust: "Rust",
  c: "C / C++",
  java: "Java / C#",
  ruby: "Ruby",
  plain: "",
};

/** Detects the syntax highlighting language from a workspace file path. */
export function detectSyntaxLanguage(path?: string): SyntaxLanguage {
  if (!path) return "plain";
  const name = path.slice(path.lastIndexOf("/") + 1);
  const lower = name.toLowerCase();
  if (lower === "dockerfile" || lower.startsWith("dockerfile.")) return "shell";
  if (lower === "makefile") return "shell";
  if (lower === ".env" || lower.startsWith(".env.")) return "shell";
  const dot = lower.lastIndexOf(".");
  if (dot <= 0) return "plain";
  return EXTENSION_TO_LANG[lower.slice(dot + 1)] ?? "plain";
}

export function syntaxLanguageLabel(lang: SyntaxLanguage): string {
  return LANGUAGE_LABELS[lang];
}

const FENCE_ALIASES: Record<string, SyntaxLanguage> = {
  ...EXTENSION_TO_LANG,
  python: "python",
  javascript: "javascript",
  typescript: "javascript",
  shell: "shell",
  shellsession: "shell",
  console: "shell",
  dockerfile: "shell",
  docker: "shell",
  powershell: "shell",
  golang: "go",
  rust: "rust",
  csharp: "java",
  kotlin: "java",
  ruby: "ruby",
  markup: "html",
  plain: "plain",
  text: "plain",
  txt: "plain",
};

/** Maps a Markdown fenced code block info string (e.g. "python", "ts", "bash") to a SyntaxLanguage. */
export function syntaxLanguageFromFence(fence?: string): SyntaxLanguage {
  if (!fence) return "plain";
  const token = fence
    .trim()
    .toLowerCase()
    .replace(/^language-/, "")
    .split(/\s+/)[0];
  return FENCE_ALIASES[token] ?? "plain";
}

const KEYWORDS: Partial<Record<SyntaxLanguage, Set<string>>> = {
  python: new Set([
    "and",
    "as",
    "assert",
    "async",
    "await",
    "break",
    "class",
    "continue",
    "def",
    "del",
    "elif",
    "else",
    "except",
    "finally",
    "for",
    "from",
    "global",
    "if",
    "import",
    "in",
    "is",
    "lambda",
    "match",
    "case",
    "nonlocal",
    "not",
    "or",
    "pass",
    "raise",
    "return",
    "try",
    "while",
    "with",
    "yield",
  ]),
  javascript: new Set([
    "as",
    "async",
    "await",
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "debugger",
    "default",
    "delete",
    "do",
    "else",
    "enum",
    "export",
    "extends",
    "finally",
    "for",
    "from",
    "function",
    "get",
    "if",
    "implements",
    "import",
    "in",
    "instanceof",
    "interface",
    "let",
    "new",
    "of",
    "package",
    "private",
    "protected",
    "public",
    "readonly",
    "return",
    "set",
    "static",
    "super",
    "switch",
    "this",
    "throw",
    "try",
    "type",
    "typeof",
    "var",
    "void",
    "while",
    "with",
    "yield",
  ]),
  php: new Set([
    "abstract",
    "and",
    "array",
    "as",
    "break",
    "callable",
    "case",
    "catch",
    "class",
    "clone",
    "const",
    "continue",
    "declare",
    "default",
    "do",
    "echo",
    "else",
    "elseif",
    "empty",
    "enddeclare",
    "endfor",
    "endforeach",
    "endif",
    "endswitch",
    "endwhile",
    "enum",
    "eval",
    "exit",
    "extends",
    "final",
    "finally",
    "fn",
    "for",
    "foreach",
    "function",
    "global",
    "goto",
    "if",
    "implements",
    "include",
    "include_once",
    "instanceof",
    "interface",
    "isset",
    "list",
    "match",
    "namespace",
    "new",
    "or",
    "print",
    "private",
    "protected",
    "public",
    "readonly",
    "require",
    "require_once",
    "return",
    "static",
    "switch",
    "throw",
    "trait",
    "try",
    "unset",
    "use",
    "var",
    "while",
    "xor",
    "yield",
  ]),
  go: new Set([
    "break",
    "case",
    "chan",
    "const",
    "continue",
    "default",
    "defer",
    "else",
    "fallthrough",
    "for",
    "func",
    "go",
    "goto",
    "if",
    "import",
    "interface",
    "map",
    "package",
    "range",
    "return",
    "select",
    "struct",
    "switch",
    "type",
    "var",
  ]),
  rust: new Set([
    "as",
    "async",
    "await",
    "break",
    "const",
    "continue",
    "crate",
    "dyn",
    "else",
    "enum",
    "extern",
    "fn",
    "for",
    "if",
    "impl",
    "in",
    "let",
    "loop",
    "match",
    "mod",
    "move",
    "mut",
    "pub",
    "ref",
    "return",
    "self",
    "Self",
    "static",
    "struct",
    "super",
    "trait",
    "type",
    "unsafe",
    "use",
    "where",
    "while",
  ]),
  c: new Set([
    "auto",
    "break",
    "case",
    "catch",
    "class",
    "const",
    "constexpr",
    "continue",
    "default",
    "delete",
    "do",
    "else",
    "enum",
    "explicit",
    "extern",
    "for",
    "friend",
    "goto",
    "if",
    "inline",
    "namespace",
    "new",
    "operator",
    "private",
    "protected",
    "public",
    "register",
    "return",
    "sizeof",
    "static",
    "struct",
    "switch",
    "template",
    "this",
    "throw",
    "try",
    "typedef",
    "typename",
    "union",
    "unsigned",
    "using",
    "virtual",
    "volatile",
    "while",
  ]),
  java: new Set([
    "abstract",
    "assert",
    "async",
    "await",
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "default",
    "do",
    "else",
    "enum",
    "extends",
    "final",
    "finally",
    "for",
    "if",
    "implements",
    "import",
    "instanceof",
    "interface",
    "namespace",
    "native",
    "new",
    "override",
    "package",
    "private",
    "protected",
    "public",
    "record",
    "return",
    "sealed",
    "static",
    "super",
    "switch",
    "synchronized",
    "this",
    "throw",
    "throws",
    "try",
    "using",
    "var",
    "virtual",
    "void",
    "volatile",
    "while",
  ]),
  ruby: new Set([
    "alias",
    "and",
    "begin",
    "break",
    "case",
    "class",
    "def",
    "defined?",
    "do",
    "else",
    "elsif",
    "end",
    "ensure",
    "for",
    "if",
    "in",
    "module",
    "next",
    "not",
    "or",
    "redo",
    "rescue",
    "retry",
    "return",
    "self",
    "super",
    "then",
    "undef",
    "unless",
    "until",
    "when",
    "while",
    "yield",
    "require",
    "require_relative",
    "include",
    "attr_accessor",
  ]),
  shell: new Set([
    "if",
    "then",
    "else",
    "elif",
    "fi",
    "for",
    "in",
    "do",
    "done",
    "while",
    "until",
    "case",
    "esac",
    "function",
    "return",
    "export",
    "local",
    "readonly",
    "unset",
    "set",
    "shift",
    "exit",
    "echo",
    "printf",
    "source",
    "FROM",
    "RUN",
    "COPY",
    "ADD",
    "WORKDIR",
    "ENV",
    "ARG",
    "EXPOSE",
    "CMD",
    "ENTRYPOINT",
    "USER",
    "VOLUME",
    "LABEL",
  ]),
  sql: new Set([
    "select",
    "from",
    "where",
    "and",
    "or",
    "not",
    "in",
    "is",
    "as",
    "on",
    "join",
    "left",
    "right",
    "inner",
    "outer",
    "full",
    "cross",
    "group",
    "by",
    "order",
    "having",
    "limit",
    "offset",
    "union",
    "all",
    "distinct",
    "insert",
    "into",
    "values",
    "update",
    "set",
    "delete",
    "create",
    "alter",
    "drop",
    "table",
    "index",
    "view",
    "database",
    "primary",
    "key",
    "foreign",
    "references",
    "constraint",
    "default",
    "check",
    "unique",
    "case",
    "when",
    "then",
    "else",
    "end",
    "exists",
    "between",
    "like",
    "ilike",
    "asc",
    "desc",
    "with",
    "returning",
    "begin",
    "commit",
    "rollback",
  ]),
};

const BOOLEANS = new Set([
  "true",
  "false",
  "null",
  "True",
  "False",
  "None",
  "nil",
  "undefined",
  "NULL",
  "TRUE",
  "FALSE",
]);
const TYPES = new Set([
  "string",
  "number",
  "boolean",
  "any",
  "unknown",
  "never",
  "object",
  "int",
  "int8",
  "int16",
  "int32",
  "int64",
  "uint",
  "uint8",
  "uint16",
  "uint32",
  "uint64",
  "float",
  "float32",
  "float64",
  "double",
  "byte",
  "rune",
  "char",
  "bool",
  "void",
  "error",
  "str",
  "list",
  "dict",
  "set",
  "tuple",
  "bytes",
  "self",
  "cls",
  "Promise",
  "Array",
  "Record",
  "Map",
  "Set",
  "Error",
  "Option",
  "Result",
  "Vec",
  "String",
  "usize",
  "isize",
  "u8",
  "u16",
  "u32",
  "u64",
  "i32",
  "i64",
  "f32",
  "f64",
]);

function pushToken(out: SyntaxToken[], kind: SyntaxTokenKind, text: string) {
  if (!text) return;
  const prev = out.at(-1);
  if (prev && prev.kind === kind) {
    prev.text += text;
  } else {
    out.push({ kind, text });
  }
}

function tokenizeJson(line: string): SyntaxToken[] {
  const out: SyntaxToken[] = [];
  const re = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|[{}[\],:]/g;
  let cursor = 0;
  for (const m of line.matchAll(re)) {
    const idx = m.index ?? 0;
    if (idx > cursor) pushToken(out, "plain", line.slice(cursor, idx));
    if (m[1]) {
      if (m[2]) {
        pushToken(out, "property", m[1]);
        pushToken(out, "punctuation", m[2]);
      } else {
        pushToken(out, "string", m[1]);
      }
    } else if (m[3]) {
      pushToken(out, "boolean", m[3]);
    } else if (/^[{}[\],:]$/.test(m[0])) {
      pushToken(out, "punctuation", m[0]);
    } else {
      pushToken(out, "number", m[0]);
    }
    cursor = idx + m[0].length;
  }
  if (cursor < line.length) pushToken(out, "plain", line.slice(cursor));
  return out;
}

function tokenizeHtmlTag(tag: string): SyntaxToken[] {
  const out: SyntaxToken[] = [];
  const openMatch = /^(<\/?)([A-Za-z][\w:-]*)/.exec(tag);
  if (!openMatch) return [{ kind: "tag", text: tag }];
  pushToken(out, "punctuation", openMatch[1]);
  pushToken(out, "tag", openMatch[2]);
  let cursor = openMatch[0].length;
  const rest = tag.slice(cursor);
  const attrRe = /([A-Za-z_:][\w:.-]*)(\s*=\s*)("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s/>]+)|(\/?>)/g;
  let localCursor = 0;
  for (const m of rest.matchAll(attrRe)) {
    const idx = m.index ?? 0;
    if (idx > localCursor) pushToken(out, "plain", rest.slice(localCursor, idx));
    if (m[4]) {
      pushToken(out, "punctuation", m[4]);
    } else {
      pushToken(out, "property", m[1]);
      pushToken(out, "punctuation", m[2]);
      pushToken(out, "string", m[3]);
    }
    localCursor = idx + m[0].length;
  }
  if (localCursor < rest.length) pushToken(out, "plain", rest.slice(localCursor));
  cursor += rest.length;
  return cursor ? out : [{ kind: "tag", text: tag }];
}

function tokenizeHtml(line: string): SyntaxToken[] {
  const out: SyntaxToken[] = [];
  const re = /<!--[\s\S]*?(?:-->|$)|<!DOCTYPE[^>]*>|<\/?[A-Za-z][^>]*>|&[A-Za-z0-9#]+;/gi;
  let cursor = 0;
  for (const m of line.matchAll(re)) {
    const idx = m.index ?? 0;
    if (idx > cursor) pushToken(out, "plain", line.slice(cursor, idx));
    const text = m[0];
    if (text.startsWith("<!--")) {
      pushToken(out, "comment", text);
    } else if (text.startsWith("<!")) {
      pushToken(out, "keyword", text);
    } else if (text.startsWith("&")) {
      pushToken(out, "number", text);
    } else {
      for (const tok of tokenizeHtmlTag(text)) pushToken(out, tok.kind, tok.text);
    }
    cursor = idx + text.length;
  }
  if (cursor < line.length) pushToken(out, "plain", line.slice(cursor));
  return out;
}

function tokenizeYaml(line: string): SyntaxToken[] {
  const out: SyntaxToken[] = [];
  const trimmed = line.trimStart();
  if (trimmed.startsWith("#")) return [{ kind: "comment", text: line }];
  if (/^\s*\[[^\]]+\]\s*$/.test(line)) return [{ kind: "tag", text: line }];

  const keyMatch = /^(\s*(?:-\s+)?)([A-Za-z0-9_.-]+)(\s*[:=])(.*)$/.exec(line);
  if (keyMatch) {
    if (keyMatch[1]) pushToken(out, "punctuation", keyMatch[1]);
    pushToken(out, "property", keyMatch[2]);
    pushToken(out, "punctuation", keyMatch[3]);
    const val = keyMatch[4];
    const valRe =
      /#.*$|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b(?:true|false|null|yes|no|on|off)\b|-?\b\d+(?:\.\d+)?\b/gi;
    let cursor = 0;
    for (const m of val.matchAll(valRe)) {
      const idx = m.index ?? 0;
      if (idx > cursor) pushToken(out, "plain", val.slice(cursor, idx));
      const t = m[0];
      if (t.startsWith("#")) pushToken(out, "comment", t);
      else if (t.startsWith('"') || t.startsWith("'")) pushToken(out, "string", t);
      else if (/^-?\d/.test(t)) pushToken(out, "number", t);
      else pushToken(out, "boolean", t);
      cursor = idx + t.length;
    }
    if (cursor < val.length) pushToken(out, "plain", val.slice(cursor));
    return out;
  }
  return tokenizeGeneric(line, "shell");
}

function tokenizeCss(line: string): SyntaxToken[] {
  const out: SyntaxToken[] = [];
  const re =
    /\/\*[\s\S]*?(?:\*\/|$)|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|@[A-Za-z-]+|#[0-9a-fA-F]{3,8}\b|\b\d+(?:\.\d+)?(?:px|rem|em|vh|vw|%|s|ms|deg|fr)?\b|([A-Za-z-]+)(\s*:)/g;
  let cursor = 0;
  for (const m of line.matchAll(re)) {
    const idx = m.index ?? 0;
    if (idx > cursor) pushToken(out, "plain", line.slice(cursor, idx));
    if (m[1]) {
      pushToken(out, "property", m[1]);
      pushToken(out, "punctuation", m[2]);
    } else if (m[0].startsWith("/*")) {
      pushToken(out, "comment", m[0]);
    } else if (m[0].startsWith('"') || m[0].startsWith("'")) {
      pushToken(out, "string", m[0]);
    } else if (m[0].startsWith("@")) {
      pushToken(out, "keyword", m[0]);
    } else {
      pushToken(out, "number", m[0]);
    }
    cursor = idx + m[0].length;
  }
  if (cursor < line.length) pushToken(out, "plain", line.slice(cursor));
  return out;
}

function tokenizeGeneric(line: string, lang: SyntaxLanguage): SyntaxToken[] {
  const out: SyntaxToken[] = [];
  const hashComment = lang === "python" || lang === "shell" || lang === "ruby" || lang === "php";
  const slashComment =
    lang === "javascript" || lang === "php" || lang === "go" || lang === "rust" || lang === "c" || lang === "java";
  const dashComment = lang === "sql";

  const parts: string[] = [];
  if (lang === "php") parts.push("<\\?(?:php|=)?|\\?>");
  if (slashComment) parts.push("\\/\\/[^\\n]*|\\/\\*[\\s\\S]*?(?:\\*\\/|$)");
  if (hashComment) parts.push("#[^\\n]*");
  if (dashComment) parts.push("--[^\\n]*|\\/\\*[\\s\\S]*?(?:\\*\\/|$)");
  if (lang === "c") parts.push("^\\s*#\\s*[A-Za-z]+");
  // Strings (including Python triple quotes & JS template literals)
  parts.push(
    "\"\"\"[\\s\\S]*?(?:\"\"\"|$)|'''[\\s\\S]*?(?:'''|$)|\"(?:\\\\.|[^\"\\\\])*\"|'(?:\\\\.|[^'\\\\])*'|`(?:\\\\.|[^`\\\\])*`",
  );
  // Variables & decorators ($var, ${var}, @decorator)
  if (lang === "php" || lang === "shell") parts.push("\\$\\{[A-Za-z0-9_:-]+\\}|\\$[A-Za-z_][A-Za-z0-9_]*");
  if (lang === "python" || lang === "javascript" || lang === "java") parts.push("@[A-Za-z_][A-Za-z0-9_.]*");
  // Numbers (hex, binary, float, int)
  parts.push("\\b0[xXbBoO][0-9a-fA-F_]+\\b|\\b\\d+(?:\\.\\d+)?(?:[eE][+-]?\\d+)?\\b");
  // Identifiers
  parts.push("\\b[A-Za-z_][A-Za-z0-9_]*\\b");

  const re = new RegExp(parts.join("|"), "g");
  const kwSet = KEYWORDS[lang];
  let cursor = 0;

  for (const m of line.matchAll(re)) {
    const idx = m.index ?? 0;
    if (idx > cursor) pushToken(out, "plain", line.slice(cursor, idx));
    const tok = m[0];

    if (lang === "php" && (tok.startsWith("<?") || tok === "?>")) {
      pushToken(out, "tag", tok);
    } else if (
      (slashComment && (tok.startsWith("//") || tok.startsWith("/*"))) ||
      (hashComment && tok.startsWith("#")) ||
      (dashComment && (tok.startsWith("--") || tok.startsWith("/*")))
    ) {
      pushToken(out, "comment", tok);
    } else if (lang === "c" && tok.trimStart().startsWith("#")) {
      pushToken(out, "keyword", tok);
    } else if (tok.startsWith('"') || tok.startsWith("'") || tok.startsWith("`")) {
      pushToken(out, "string", tok);
    } else if (tok.startsWith("$") || tok.startsWith("@")) {
      pushToken(out, "variable", tok);
    } else if (/^\d/.test(tok)) {
      pushToken(out, "number", tok);
    } else {
      const lookup = lang === "sql" ? tok.toLowerCase() : tok;
      if (BOOLEANS.has(tok)) {
        pushToken(out, "boolean", tok);
      } else if (kwSet?.has(lookup)) {
        pushToken(out, "keyword", tok);
      } else if (TYPES.has(tok)) {
        pushToken(out, "type", tok);
      } else if (line[idx + tok.length] === "(") {
        pushToken(out, "function", tok);
      } else {
        pushToken(out, "plain", tok);
      }
    }
    cursor = idx + tok.length;
  }

  if (cursor < line.length) pushToken(out, "plain", line.slice(cursor));
  return out;
}

/** Maximum single-line length tokenized; longer (e.g. minified) lines fall back to plain text. */
export const MAX_HIGHLIGHT_LINE_CHARS = 2_000;

/** Maximum JSON length pretty-printed inline. */
export const MAX_PRETTY_JSON_CHARS = 200_000;

/** Tokenizes a single line of source code for syntax highlighting. */
export function tokenizeLine(line: string, lang: SyntaxLanguage): SyntaxToken[] {
  if (!line || lang === "plain" || line.length > MAX_HIGHLIGHT_LINE_CHARS) {
    return line ? [{ kind: "plain", text: line }] : [];
  }
  switch (lang) {
    case "json":
      return tokenizeJson(line);
    case "html":
      return tokenizeHtml(line);
    case "yaml":
      return tokenizeYaml(line);
    case "css":
      return tokenizeCss(line);
    default:
      return tokenizeGeneric(line, lang);
  }
}

/** Tailwind color classes for each syntax token kind (tuned for both light and dark themes). */
export const SYNTAX_TOKEN_CLASSES: Record<SyntaxTokenKind, string> = {
  plain: "",
  comment: "italic text-zinc-500 dark:text-zinc-400",
  keyword: "font-medium text-purple-600 dark:text-purple-400",
  string: "text-emerald-600 dark:text-emerald-400",
  number: "text-amber-600 dark:text-amber-400",
  boolean: "font-medium text-orange-600 dark:text-orange-400",
  property: "text-sky-600 dark:text-sky-400",
  tag: "text-rose-600 dark:text-rose-400",
  variable: "text-cyan-600 dark:text-cyan-400",
  function: "text-blue-600 dark:text-blue-400",
  type: "text-teal-600 dark:text-teal-400",
  operator: "text-pink-600 dark:text-pink-400",
  punctuation: "text-muted-foreground",
};

/** Pretty-prints valid JSON with 2-space indentation, or returns null if invalid or oversized. */
export function tryPrettyJson(content: string): string | null {
  const trimmed = content.trim();
  if (!trimmed || trimmed.length > MAX_PRETTY_JSON_CHARS || (trimmed[0] !== "{" && trimmed[0] !== "[")) return null;
  try {
    return JSON.stringify(JSON.parse(trimmed), null, 2);
  } catch {
    return null;
  }
}
