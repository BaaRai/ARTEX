import { applyRows, toRows } from "./tool-schema-rows.ts";
import assert from "node:assert/strict";
import test from "node:test";

const idUnion = () => ({
  anyOf: [
    { type: "integer", minimum: 1, description: "Finding ID" },
    { type: "string", description: "Finding ID" },
  ],
});
const schema = (props) => ({ type: "object", properties: props, required: ["finding_id"] });

test("a union parameter shows the types and description of its branches", () => {
  const [row] = toRows(schema({ finding_id: idUnion() }));
  assert.equal(row.type, "integer | string");
  assert.equal(row.description, "Finding ID");
  assert.equal(row.scalar, false);
  assert.equal(row.required, true);
});

test("saving without edits leaves a union parameter unchanged", () => {
  const before = schema({
    finding_id: idUnion(),
    items: { type: "array", description: "list", items: { type: "object", properties: { id: idUnion() } } },
  });
  assert.deepEqual(applyRows(before, toRows(before)), before);
});

test("saving without edits keeps branch descriptions that differ", () => {
  const union = {
    anyOf: [
      { type: "integer", description: "number" },
      { type: "string", description: "text" },
    ],
  };
  const before = schema({ finding_id: union });
  assert.deepEqual(applyRows(before, toRows(before)), before);
});

test("an edited description goes into every branch, never beside anyOf", () => {
  const before = schema({ finding_id: idUnion() });
  const rows = toRows(before).map((r) => ({ ...r, description: "Edited" }));
  const { finding_id } = applyRows(before, rows).properties;
  assert.deepEqual(Object.keys(finding_id), ["anyOf"]);
  assert.deepEqual(
    finding_id.anyOf.map((b) => b.description),
    ["Edited", "Edited"],
  );
});

test("a description already saved beside anyOf moves into the branches", () => {
  const before = schema({ finding_id: { ...idUnion(), description: "Mine" } });
  const { finding_id } = applyRows(before, toRows(before)).properties;
  assert.deepEqual(Object.keys(finding_id), ["anyOf"]);
  assert.deepEqual(
    finding_id.anyOf.map((b) => b.description),
    ["Mine", "Mine"],
  );
});

test("a scalar parameter keeps its description and typed default", () => {
  const before = schema({ limit: { type: "integer", description: "max", default: 5 } });
  const rows = toRows(before).map((r) => ({ ...r, defaultStr: "7" }));
  assert.deepEqual(applyRows(before, rows).properties.limit, { type: "integer", description: "max", default: 7 });
});

test("an array with a union beside its type keeps its nested fields", () => {
  const before = schema({
    items: {
      type: "array",
      description: "list",
      items: { type: "object", properties: { id: { type: "string", description: "ID" } } },
      anyOf: [{ minItems: 1 }, { maxItems: 0 }],
    },
  });
  const rows = toRows(before);
  assert.deepEqual(
    rows.map((r) => [r.parentKey, r.name, r.type]),
    [
      [undefined, "items", "array"],
      ["items", "id", "string"],
    ],
  );
  assert.deepEqual(applyRows(before, rows), before);
  const edited = rows.map((r) => (r.parentKey ? { ...r, description: "Edited" } : r));
  assert.equal(applyRows(before, edited).properties.items.items.properties.id.description, "Edited");
});

test("an integer with a union beside its type keeps its editable default", () => {
  const before = schema({
    limit: {
      type: "integer",
      description: "max",
      default: 5,
      anyOf: [
        { type: "integer", maximum: 10 },
        { type: "integer", minimum: 100 },
      ],
    },
  });
  const [row] = toRows(before);
  assert.equal(row.type, "integer");
  assert.equal(row.scalar, true);
  assert.equal(row.defaultStr, "5");
  const { limit } = applyRows(before, [{ ...row, defaultStr: "7", description: "Edited" }]).properties;
  assert.deepEqual(limit, { ...before.properties.limit, default: 7, description: "Edited" });
});

test("a union with a boolean or an untyped branch is saved with its branches intact", () => {
  for (const branch of [true, false, { enum: ["all"] }]) {
    const anyOf = [{ type: "string", description: "text" }, branch];
    const before = schema({ target: { anyOf, description: "Target" } });
    const rows = toRows(before);
    assert.equal(rows[0].description, "Target");
    assert.deepEqual(applyRows(before, rows), before);
    const edited = applyRows(before, [{ ...rows[0], description: "Edited" }]).properties.target;
    assert.deepEqual(edited, { anyOf, description: "Edited" });
  }
});
