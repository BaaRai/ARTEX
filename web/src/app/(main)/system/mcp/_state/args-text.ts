// Round-trip between the MCP form's one-line arguments editor and argv.
// A plain join(" ") / split(/\s+/) loses every argument that contains a space,
// so the editor text is quoted on the way in and parsed shell-like on the way
// out.

// argsToText renders argv for the editor, quoting entries that are not a safe
// bare token.
export function argsToText(args: string[]): string {
  return args
    .map((arg) => (/^[A-Za-z0-9_./:=@+-]+$/.test(arg) ? arg : `"${arg.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`))
    .join(" ");
}

// parseArgsText splits the editor text into argv: whitespace separates, single
// quotes group literally, double quotes group with backslash escapes.
export function parseArgsText(text: string): string[] {
  const out: string[] = [];
  let cur = "";
  let started = false;
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === quote) {
        quote = null;
        continue;
      }
      if (quote === '"' && ch === "\\" && i + 1 < text.length) {
        cur += text[++i];
        continue;
      }
      cur += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      started = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (started) out.push(cur);
      cur = "";
      started = false;
      continue;
    }
    cur += ch;
    started = true;
  }
  if (started) out.push(cur);
  return out;
}
