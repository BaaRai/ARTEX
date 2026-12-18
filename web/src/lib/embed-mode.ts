/**
 * Chromeless task-detail view for embedded consoles.
 *
 * Opt-in through the page URL (`?embed=1` or `?embed=true`) and only on the
 * task detail route. No cookies, no persistent preference: removing the query
 * parameter restores the normal full console on the next navigation.
 */
export const EMBED_QUERY_PARAM = "embed";

export function isEmbedValue(value: string | null): boolean {
  return value === "1" || value === "true";
}

export function isEmbeddedQuery(search: string): boolean {
  return isEmbedValue(new URLSearchParams(search).get(EMBED_QUERY_PARAM));
}

export function isEmbeddedTaskPath(pathname: string): boolean {
  return pathname.replace(/\/+$/, "") === "/function/tasks/detail";
}
