import { deleteFindingsInBatches, MAX_DELETE_FINDINGS_BATCH } from "./delete-finding-batches.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("deleteFindingsInBatches deletes 600 ids in order and reports every processed id", async () => {
  const ids = Array.from({ length: 600 }, (_, index) => `f-${index + 1}`);
  const calls = [];
  const processed = [];

  const result = await deleteFindingsInBatches(
    ids,
    async (batch) => {
      calls.push(batch);
      return { deleted: batch.length };
    },
    (batch) => processed.push(...batch),
  );

  assert.deepEqual(
    calls.map((batch) => batch.length),
    [MAX_DELETE_FINDINGS_BATCH, 100],
  );
  assert.deepEqual(calls.flat(), ids);
  assert.deepEqual(processed, ids);
  assert.deepEqual(result, { deleted: 600, processed: ids });
});

test("deleteFindingsInBatches stops on failure and reports only successful ids as processed", async () => {
  const ids = Array.from({ length: 1_100 }, (_, index) => `f-${index + 1}`);
  const error = new Error("second batch failed");
  const calls = [];
  const processed = [];

  const result = await deleteFindingsInBatches(
    ids,
    async (batch) => {
      calls.push(batch);
      if (calls.length === 2) throw error;
      return { deleted: batch.length };
    },
    (batch) => processed.push(...batch),
  );

  assert.deepEqual(
    calls.map((batch) => batch.length),
    [MAX_DELETE_FINDINGS_BATCH, MAX_DELETE_FINDINGS_BATCH],
  );
  assert.deepEqual(processed, ids.slice(0, MAX_DELETE_FINDINGS_BATCH));
  assert.deepEqual(result, {
    deleted: MAX_DELETE_FINDINGS_BATCH,
    processed: ids.slice(0, MAX_DELETE_FINDINGS_BATCH),
    error,
  });
});

test("deleteFindingsInBatches makes no call for an empty id list", async () => {
  let deleteCalls = 0;
  let callbackCalls = 0;

  const result = await deleteFindingsInBatches(
    [],
    async () => {
      deleteCalls++;
      return { deleted: 0 };
    },
    () => callbackCalls++,
  );

  assert.equal(deleteCalls, 0);
  assert.equal(callbackCalls, 0);
  assert.deepEqual(result, { deleted: 0, processed: [] });
});
