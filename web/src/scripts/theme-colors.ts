import { parse, type Root } from "postcss";
import selectorParser from "postcss-selector-parser";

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

// Compare the decoded attribute value so quote style and CSS escapes don't change the preset.
function presetScope(selector: string, preset: string) {
  if (!selector.startsWith(":root[") && !selector.startsWith(".dark:root[")) return;
  const { nodes } = selectorParser().astSync(selector).first;
  const attribute = nodes.at(-1);
  if (
    attribute?.type === "attribute" &&
    !attribute.namespace &&
    attribute.attribute === "data-theme-preset" &&
    attribute.operator === "=" &&
    attribute.value === preset
  ) {
    return nodes.slice(0, -1).join("");
  }
}

export function readThemeColors(css: string | Root, preset?: string): { light: string; dark: string } {
  const root = typeof css === "string" ? parse(css) : css;
  const primary = { light: "", dark: "" };

  root.walkDecls("--primary", (declaration) => {
    const rule = declaration.parent;
    if (rule?.type !== "rule" || rule.parent?.type !== "root") return;

    const scopes = preset ? rule.selectors.map((selector) => presetScope(selector, preset)) : rule.selectors;
    if (scopes.includes(":root")) primary.light = declaration.value.trim();
    if (scopes.includes(preset ? ".dark:root" : ".dark")) primary.dark = declaration.value.trim();
  });

  return primary;
}
