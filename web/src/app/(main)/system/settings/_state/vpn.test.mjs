import { QueryClient, QueryObserver } from "@tanstack/react-query";

import {
  badgeFor,
  exposes,
  fileProblem,
  formatDuration,
  formatRate,
  labelFromFile,
  loginMissing,
  mergeSamples,
  mergeStatus,
  overlapTracker,
  statusRead,
  vpnVerdict,
} from "./vpn.ts";
import assert from "node:assert/strict";
import test from "node:test";

const sample = (t, rx = t) => ({ t, rx_bps: rx, tx_bps: 0 });

const status = (over = {}, options = {}) => ({
  available: true,
  unavailable_reason: "",
  unavailable_code: "",
  enforced: true,
  route: "vpn",
  runner_synced: true,
  state: "connected",
  blocked: false,
  profile: { id: 1, label: "NL", kind: "wireguard" },
  since: "2026-12-30T01:02:03Z",
  exit_ip: "203.0.113.9",
  tunnel_ips: ["10.2.0.2"],
  server: "192.0.2.10:51820",
  rx_bytes: 6000,
  tx_bytes: 60,
  samples: [],
  options: { kill_switch: true, lockdown: false, llm: false, services: false, ...options },
  error: "",
  log: [],
  ...over,
});
const off = { route: "direct", state: "disconnected", profile: null };

test("mergeSamples appends new samples without duplicates, in time order", () => {
  assert.deepEqual(
    mergeSamples([sample(1), sample(2)], [sample(2, 9), sample(3)]).map((s) => [s.t, s.rx_bps]),
    [
      [1, 1],
      [2, 9],
      [3, 3],
    ],
  );
  assert.deepEqual(mergeSamples([], []), []);
});

test("mergeSamples keeps the last 600 and leaves its input alone", () => {
  const old = Array.from({ length: 600 }, (_, i) => sample(i));
  const merged = mergeSamples(old, [sample(600), sample(601)]);
  assert.equal(merged.length, 600);
  assert.equal(merged[0].t, 2);
  assert.equal(merged.at(-1).t, 601);
  assert.equal(old.length, 600);
});

test("mergeStatus continues the graph of the same profile only", () => {
  const old = status({ samples: [sample(1)] });
  const times = (next) => mergeStatus(old, next).samples.map((s) => s.t);
  assert.deepEqual(times(status({ samples: [sample(2)] })), [1, 2]);
  assert.deepEqual(times(status({ samples: [sample(2)], profile: { id: 2, label: "B", kind: "openvpn" } })), [2]);
  assert.deepEqual(times(status(off)), []);
  assert.deepEqual(mergeStatus(undefined, old).samples, [sample(1)]);
});

test("formatRate shows bits per second in decimal units", () => {
  assert.equal(formatRate(0), "0 bit/s");
  assert.equal(formatRate(800), "800 bit/s");
  assert.equal(formatRate(1500000), "1.5 Mbit/s");
  assert.equal(formatRate(999_960), "1 Mbit/s");
  assert.equal(formatRate(2_000_000_000_000), "2000 Gbit/s");
  assert.equal(formatRate(-1), "0 bit/s");
  assert.equal(formatRate(Number.NaN), "0 bit/s");
});

test("formatDuration shows hours, minutes and seconds", () => {
  assert.equal(formatDuration(2530000), "00:42:10");
  assert.equal(formatDuration(0), "00:00:00");
  assert.equal(formatDuration(-5000), "00:00:00");
  assert.equal(formatDuration(100 * 3600 * 1000), "100:00:00");
  assert.equal(formatDuration(Number.NaN), "00:00:00");
});

test("badgeFor: protected only when connected on the VPN route with nothing going around it", () => {
  assert.equal(badgeFor(status()), "protected");
  assert.equal(badgeFor(status({ route: "direct" })), "unprotected");
  assert.equal(badgeFor(status({ route: "proxy" })), "unprotected");
  assert.equal(badgeFor(status({ available: false })), "unprotected");
  assert.equal(badgeFor(status({ enforced: false })), "unprotected");
});

test("badgeFor: blocked traffic is blocked in every state", () => {
  for (const state of ["connecting", "reconnecting", "error"]) {
    assert.equal(badgeFor(status({ state, blocked: true })), "blocked");
  }
  assert.equal(badgeFor(status({ ...off, route: "vpn", blocked: true }, { lockdown: true })), "blocked");
  assert.equal(badgeFor(status({ available: false, state: "error", blocked: true })), "blocked");
});

test("badgeFor: blocked traffic is unprotected when commands on the host can go around the block", () => {
  for (const state of ["connecting", "reconnecting", "error"]) {
    assert.equal(badgeFor(status({ enforced: false, state, blocked: true })), "unprotected");
  }
  const lockdown = status({ ...off, route: "vpn", enforced: false, blocked: true }, { lockdown: true });
  assert.equal(badgeFor(lockdown), "unprotected");
});

test("badgeFor: unprotected while the runner has not confirmed the VPN route", () => {
  for (const runner_synced of [false, undefined]) {
    assert.equal(badgeFor(status({ runner_synced })), "unprotected");
    assert.equal(badgeFor(status({ runner_synced, state: "connecting", blocked: true })), "unprotected");
    assert.equal(badgeFor(status({ runner_synced, state: "connecting", blocked: false })), "unprotected");
    // Off the VPN route it says nothing.
    assert.equal(badgeFor(status({ ...off, runner_synced, available: false })), "hidden");
  }
});

test("badgeFor: no VPN in use, or dropped without the kill switch, is unprotected", () => {
  assert.equal(badgeFor(status(off)), "unprotected");
  assert.equal(badgeFor(status({ route: "direct", state: "error" }, { kill_switch: false })), "unprotected");
});

test("badgeFor: hidden when the feature is off, unless a stored VPN is ignored", () => {
  assert.equal(badgeFor(status({ ...off, available: false })), "hidden");
  assert.equal(badgeFor(status({ ...off, available: false, route: "proxy" })), "hidden");
  assert.equal(badgeFor(status({ ...off, available: false }, { lockdown: true })), "unprotected");
  assert.equal(badgeFor(status({ available: false, route: "direct", state: "disconnected" })), "unprotected");
});

test("exposes: a change that ends the VPN route now, by the server's rule", () => {
  const down = { state: "error", blocked: true };
  assert.equal(exposes(status(down), { kill_switch: false }), true);
  assert.equal(exposes(status({ state: "reconnecting", blocked: true }), { kill_switch: false }), true);
  assert.equal(exposes(status({ state: "connecting", blocked: true }), { kill_switch: false }), false);
  assert.equal(exposes(status(), { kill_switch: false }), false);
  assert.equal(exposes(status(down, { lockdown: true }), { kill_switch: false }), false);
  assert.equal(exposes(status(down, { lockdown: true }), { lockdown: false }), false);
  const lockedOut = status({ ...off, route: "vpn", blocked: true }, { lockdown: true });
  assert.equal(exposes(lockedOut, { lockdown: false }), true);
  assert.equal(exposes(status(off), { kill_switch: false }), false);
});

test("fileProblem checks the name and the size before the file is read", () => {
  assert.equal(fileProblem({ name: "nl.conf", size: 256 * 1024 }), null);
  assert.equal(fileProblem({ name: "Lab.OVPN", size: 1 }), null);
  assert.equal(fileProblem({ name: "nl.conf", size: 256 * 1024 + 1 }), "size");
  assert.equal(fileProblem({ name: "nl.txt", size: 1 }), "type");
  assert.equal(fileProblem({ name: "nl.conf", size: 0 }), "empty");
});

test("labelFromFile drops the extension and stays within the server's limit", () => {
  assert.equal(labelFromFile("NL-Amsterdam.conf"), "NL-Amsterdam");
  assert.equal(labelFromFile("lab.v2.OVPN"), "lab.v2");
  assert.equal([...labelFromFile(`${"é".repeat(150)}.conf`)].length, 100);
});

test("loginMissing: a login is asked for only when the file needs one that is not stored", () => {
  const p = { needs_login: true, username_set: true, password_set: true };
  assert.equal(loginMissing(p), false);
  assert.equal(loginMissing({ ...p, password_set: false }), true);
  assert.equal(loginMissing({ ...p, username_set: false }), true);
  assert.equal(loginMissing({ needs_login: false, username_set: false, password_set: false }), false);
});

test("vpnVerdict: an answer that is not current is never protected or blocked", () => {
  assert.equal(vpnVerdict(status(), "current"), "protected");
  for (const read of ["failed", "loading"]) {
    assert.equal(vpnVerdict(status(), read), "unknown");
    assert.equal(vpnVerdict(status({ state: "error", blocked: true }), read), "unknown");
  }
  assert.equal(vpnVerdict(undefined, "failed"), "unknown");
});

test("vpnVerdict: waiting for the runner, and no VPN at all", () => {
  assert.equal(vpnVerdict(status({ runner_synced: false }), "current"), "waiting");
  assert.equal(vpnVerdict(status({ ...off, available: false }), "current"), "unprotected");
});

test("statusRead: an answer grows old when no other follows", () => {
  const read = { dataUpdatedAt: 100_000, errorUpdatedAt: 0, isError: false };
  assert.equal(statusRead(read, 100_000), "current");
  assert.equal(statusRead(read, 125_000), "current");
  assert.equal(statusRead(read, 125_001), "failed");
  assert.equal(statusRead({ ...read, dataUpdatedAt: 0 }, 100_000), "loading");
});

test("statusRead: a failure in the same millisecond as the last answer counts", () => {
  assert.equal(statusRead({ dataUpdatedAt: 5, errorUpdatedAt: 5, isError: true }, 5), "failed");
});

// The states come from a real query, as the hook gets them.
function statusQuery() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, networkMode: "always" } } });
  let answer;
  const queryFn = () =>
    new Promise((resolve, reject) => {
      answer = { resolve, reject };
    });
  const observer = new QueryObserver(client, { queryKey: ["vpnStatus"], queryFn });
  const stop = observer.subscribe(() => undefined);
  const verdict = () => {
    const result = observer.getCurrentResult();
    const read = statusRead(result, Date.now());
    return [read, vpnVerdict(result.data, read)];
  };
  const pause = () => new Promise((resolve) => setTimeout(resolve, 5));
  return {
    verdict,
    poll: () => void observer.refetch(),
    succeed: async () => {
      answer.resolve(status());
      await pause();
    },
    fail: async () => {
      answer.reject(new Error("no answer"));
      await pause();
    },
    stop: () => {
      stop();
      client.clear();
    },
  };
}

test("a failed poll ends the verdict until the next answer, also while a retry runs", async (t) => {
  const query = statusQuery();
  t.after(query.stop);
  await query.succeed();
  assert.deepEqual(query.verdict(), ["current", "protected"]);
  query.poll();
  assert.deepEqual(query.verdict(), ["current", "protected"]);
  await query.fail();
  assert.deepEqual(query.verdict(), ["failed", "unknown"]);
  query.poll();
  assert.deepEqual(query.verdict(), ["failed", "unknown"]);
  await query.succeed();
  assert.deepEqual(query.verdict(), ["current", "protected"]);
});

test("a first poll that failed stays failed while the retry runs", async (t) => {
  const query = statusQuery();
  t.after(query.stop);
  assert.deepEqual(query.verdict(), ["loading", "unknown"]);
  await query.fail();
  assert.deepEqual(query.verdict(), ["failed", "unknown"]);
  query.poll();
  assert.deepEqual(query.verdict(), ["failed", "unknown"]);
  await query.succeed();
  assert.deepEqual(query.verdict(), ["current", "protected"]);
});

test("overlapTracker: every change of an overlapping group is told", () => {
  const changes = overlapTracker();
  changes.start(1);
  assert.equal(changes.end(1), false);
  changes.start(1);
  changes.start(1);
  assert.equal(changes.end(1), true);
  assert.equal(changes.end(1), true);
  changes.start(1);
  assert.equal(changes.end(1), false);
});

test("overlapTracker: a read that ended during the change is told", () => {
  const changes = overlapTracker();
  changes.start(1);
  assert.equal(changes.end(2), true);
  changes.start(2);
  assert.equal(changes.end(2), false);
});
