import { type Selector, transform } from "lightningcss";
import { parse, type Root } from "postcss";

export function readThemePreset(css: string, file: string) {
  const root = parse(css);
  const comments = root.nodes
    .filter((node) => node.type === "comment")
    // PostCSS can store a trailing nonbreaking space from the preset name in raws.right.
    .map((comment) => comment.text + (comment.raws.right ?? ""))
    .join("\n");

  const fallback = file.replace(/\.css$/, "");
  let label = comments.match(/^[ \t]*\*?[ \t]*label:(.*)$/m)?.[1].trim();
  let value = comments.match(/^[ \t]*\*?[ \t]*value:[ \t\f]*(.*?)[ \t\f]*$/m)?.[1];

  if (!label) {
    console.warn(`⚠️ No 'label:' found in ${file}, using filename as fallback.`);
    label = fallback;
  }
  if (!value) {
    console.warn(`⚠️ No 'value:' found in ${file}, using filename as fallback.`);
    value = fallback;
  }

  return { label, value, primary: readThemeColors(root, value) };
}

// Parse only the selector list. PostCSS keeps the original --primary value, while
// Lightning CSS decodes escapes and drops invalid selectors as a browser would.
function parseSelectors(selector: string) {
  let selectors: Selector[] = [];
  transform({
    filename: "preset.css",
    code: Buffer.from(`${selector} {}`),
    errorRecovery: true,
    visitor: {
      Rule(rule) {
        if (rule.type === "style") selectors = rule.value.selectors;
      },
    },
  });
  return selectors;
}

function asciiLower(value: string) {
  return value.replace(/[A-Z]/g, (letter) => letter.toLowerCase());
}

function presetMode(selector: Selector, preset: string) {
  // Only :root, the preset attribute and an optional .dark class may share this compound selector.
  const dark = selector.some((part) => part.type === "class" && part.name === "dark");
  if (selector.length !== (dark ? 3 : 2)) return;
  if (!selector.some((part) => part.type === "pseudo-class" && part.kind === "root")) return;
  const attribute = selector.find((part) => part.type === "attribute");
  if (!attribute || attribute.namespace || asciiLower(attribute.name) !== "data-theme-preset") return;
  const match = attribute.operation;
  if (match?.operator !== "equal") return;
  const insensitive = match.caseSensitivity === "ascii-case-insensitive";
  if (insensitive ? asciiLower(match.value) !== asciiLower(preset) : match.value !== preset) return;
  return dark ? "dark" : "light";
}

export function readThemeColors(css: string | Root, preset?: string): { light: string; dark: string } {
  const root = typeof css === "string" ? parse(css) : css;
  const primary = { light: "", dark: "" };

  root.walkDecls("--primary", (declaration) => {
    const rule = declaration.parent;
    if (rule?.type !== "rule" || rule.parent?.type !== "root") return;

    const color = declaration.value.trim();
    if (!preset) {
      if (rule.selectors.includes(":root")) primary.light = color;
      if (rule.selectors.includes(".dark")) primary.dark = color;
      return;
    }

    for (const selector of parseSelectors(rule.selector)) {
      const mode = presetMode(selector, preset);
      if (mode) primary[mode] = color;
    }
  });

  return primary;
}
