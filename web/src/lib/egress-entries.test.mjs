import { EGRESS_CARD_ENTRY_LIMIT, egressDisplayEntries, egressEntryKey } from "./egress-entries.ts";
import assert from "node:assert/strict";
import test from "node:test";

const entry = (
  n,
  ts = `2026-12-06T01:${String(39 + Math.floor(n / 60)).padStart(2, "0")}:${String(n % 60).padStart(2, "0")}Z`,
  host = `h${n}.example`,
) => ({
  ts,
  host,
  port: 443,
  protocol: "https-connect",
  bytes: n,
});

test("entries are ordered newest first whatever the backend appended", () => {
  const oldestFirst = [
    entry(1, "2026-12-06T01:39:41Z"),
    entry(2, "2026-12-06T01:39:42Z"),
    entry(3, "2026-12-06T01:39:43Z"),
  ];
  const newestFirst = [...oldestFirst].reverse();
  for (const given of [oldestFirst, newestFirst]) {
    const { recent } = egressDisplayEntries(given);
    assert.deepEqual(
      recent.map((e) => e.ts),
      ["2026-12-06T01:39:43Z", "2026-12-06T01:39:42Z", "2026-12-06T01:39:41Z"],
    );
  }
});

test("the card shows at most its bound and names the truncation itself", () => {
  const within = Array.from({ length: EGRESS_CARD_ENTRY_LIMIT }, (_, i) => entry(i));
  const { recent, cardTruncated } = egressDisplayEntries(within);
  assert.equal(recent.length, EGRESS_CARD_ENTRY_LIMIT);
  assert.equal(cardTruncated, false);

  // One entry more than the card shows is already a truncation the card must
  // name: the backend only sets entries_truncated past 100 records, so between
  // the card's bound and that the notice is the card's own job (#1066).
  const beyond = Array.from({ length: EGRESS_CARD_ENTRY_LIMIT + 1 }, (_, i) => entry(i));
  const out = egressDisplayEntries(beyond);
  assert.equal(out.recent.length, EGRESS_CARD_ENTRY_LIMIT);
  assert.equal(out.cardTruncated, true);
  // The newest ten by timestamp: bytes 10 down to 1.
  assert.deepEqual(
    out.recent.map((e) => e.bytes),
    [10, 9, 8, 7, 6, 5, 4, 3, 2, 1],
  );
});

test("a shorter list is never reported as truncated", () => {
  const { cardTruncated } = egressDisplayEntries([entry(1), entry(2)]);
  assert.equal(cardTruncated, false);
  assert.deepEqual(egressDisplayEntries([]).cardTruncated, false);
});

test("identical decisions in the same second get distinct keys", () => {
  const hit = entry(7, "2026-12-06T01:39:40Z");
  assert.notEqual(egressEntryKey(hit, 0), egressEntryKey(hit, 1));
  assert.equal(egressEntryKey(hit, 0), egressEntryKey(hit, 0));
  // A different decision still changes the key even at the same position.
  assert.notEqual(egressEntryKey(hit, 0), egressEntryKey({ ...hit, bytes: 8 }, 0));
});
