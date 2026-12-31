import type { ParamRow } from "./tool-editor.reducer";

type Property = Record<string, unknown>;

// A union parameter (such as an ID sent as integer or string) is an anyOf-only
// object: Gemini rejects any other keyword beside anyOf, so its type and
// description live in the branches. A property with a type of its own, or with a
// branch that is not a typed object (a boolean schema, say), is not one of these.
function branchesOf(p: Property | undefined): Property[] | undefined {
  if (!p || "type" in p || !Array.isArray(p.anyOf) || p.anyOf.length === 0) return undefined;
  const branches = p.anyOf as (Property | boolean | null)[];
  return branches.every((b) => typeof b === "object" && typeof b?.type === "string")
    ? (branches as Property[])
    : undefined;
}

function typeOf(p: Property | undefined): string {
  const branches = branchesOf(p);
  return branches ? branches.map((b) => String(b?.type ?? "")).join(" | ") : String(p?.type ?? "");
}

function descriptionOf(p: Property | undefined): string {
  const own = String(p?.description ?? "");
  return own || String(branchesOf(p)?.find((b) => b?.description)?.description ?? "");
}

function setDescription(p: Property, description: string) {
  const branches = branchesOf(p);
  if (!branches) {
    p.description = description;
    return;
  }
  // Untouched branches keep their own texts.
  if (description !== descriptionOf(p) || p.description) {
    for (const b of branches) b.description = description;
  }
  delete p.description;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function toRows(schema: Record<string, any>): ParamRow[] {
  const props = (schema?.properties ?? {}) as Record<string, Record<string, unknown>>;
  const required = new Set<string>((schema?.required as string[]) ?? []);
  const rows: ParamRow[] = [];
  for (const [name, p] of Object.entries(props)) {
    const type = typeOf(p);
    const hasDefault = p != null && "default" in p && (p as Record<string, unknown>).default != null;
    rows.push({
      name,
      type,
      required: required.has(name),
      description: descriptionOf(p),
      defaultStr: hasDefault ? String((p as Record<string, unknown>).default) : "",
      scalar: ["string", "integer", "number", "boolean"].includes(type),
    });
    // Expand items.properties for array params so sub-fields are editable.
    if (type === "array") {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const itemProps = (p as any)?.items?.properties as Record<string, Record<string, unknown>> | undefined;
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const itemRequired = new Set<string>(((p as any)?.items?.required as string[]) ?? []);
      if (itemProps) {
        for (const [subName, subP] of Object.entries(itemProps)) {
          const subType = typeOf(subP);
          const subHasDefault = subP != null && "default" in subP && subP.default != null;
          rows.push({
            name: subName,
            type: subType,
            required: itemRequired.has(subName),
            description: descriptionOf(subP),
            defaultStr: subHasDefault ? String(subP.default) : "",
            scalar: ["string", "integer", "number", "boolean"].includes(subType),
            parentKey: name,
          });
        }
      }
    }
  }
  return rows;
}

// coerceDefault turns the edited default string back into a typed JSON value, or
// undefined to drop the "default" key entirely.
function coerceDefault(type: string, raw: string): unknown {
  const s = raw.trim();
  if (s === "") return undefined;
  if (type === "integer" || type === "number") {
    const n = Number(s);
    return Number.isNaN(n) ? undefined : n;
  }
  if (type === "boolean") return s === "true";
  return raw;
}

// applyRows writes edited rows back into a deep-copied schema (structure untouched).
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function applyRows(schema: Record<string, any>, rows: ParamRow[]): Record<string, any> {
  const next = structuredClone(schema ?? {});
  const props = (next.properties ?? {}) as Record<string, Record<string, unknown>>;
  for (const r of rows) {
    if (r.parentKey) {
      // Sub-field of an array param's items.properties
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const parent = props[r.parentKey] as any;
      const subP = parent?.items?.properties?.[r.name] as Record<string, unknown> | undefined;
      if (!subP) continue;
      setDescription(subP, r.description);
      if (r.scalar) {
        const dv = coerceDefault(r.type, r.defaultStr);
        if (dv === undefined) delete subP.default;
        else subP.default = dv;
      }
    } else {
      const p = props[r.name];
      if (!p) continue;
      setDescription(p, r.description);
      if (r.scalar) {
        const dv = coerceDefault(r.type, r.defaultStr);
        if (dv === undefined) delete p.default;
        else p.default = dv;
      }
    }
  }
  return next;
}
