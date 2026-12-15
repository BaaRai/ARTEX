import { parse } from "postcss";

export function readThemeColors(css: string, preset?: string): { light: string; dark: string } {
  const light = preset ? `:root[data-theme-preset="${preset}"]` : ":root";
  const dark = preset ? `.dark${light}` : ".dark";
  const primary = { light: "", dark: "" };

  parse(css).walkDecls("--primary", (declaration) => {
    const rule = declaration.parent;
    if (rule?.type !== "rule" || rule.parent?.type !== "root") return;

    if (rule.selectors.includes(light)) primary.light = declaration.value.trim();
    if (rule.selectors.includes(dark)) primary.dark = declaration.value.trim();
  });

  return primary;
}
