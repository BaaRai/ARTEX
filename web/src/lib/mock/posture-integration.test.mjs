import assert from "node:assert/strict";
import test from "node:test";

process.env.NEXT_PUBLIC_MOCK = "1";
const events = [];
globalThis.window = {
  dispatchEvent: (event) => events.push(event.type),
  localStorage: { getItem: () => null },
  navigator: { languages: ["en"], language: "en" },
};
globalThis.Event = class {
  constructor(type) {
    this.type = type;
  }
};

const { api, http, TARGET_GATE_POSTURE_REFRESH_EVENT } = await import("../api.ts");
const { getMockTargetGatePosture } = await import("./handler.ts");

test("mock task mutations refresh truthful posture", async () => {
  const initial = await http("/target-gate/posture");
  assert.equal(initial.ungated_unfinished_tasks, 1);
  assert.equal(initial.explicit_opt_out_tasks, 1);

  const created = await http("/tasks", {
    method: "POST",
    body: JSON.stringify({ name: "gate demo", description: "gate demo", goal: "fixture", target_gate: false }),
  });
  let posture = await http("/target-gate/posture");
  assert.equal(posture.ungated_unfinished_tasks, 2);
  assert.equal(posture.explicit_opt_out_tasks, 2);

  await http(`/tasks/${created.id}`, { method: "PATCH", body: JSON.stringify({ target_gate: true }) });
  posture = await http("/target-gate/posture");
  assert.equal(posture.ungated_unfinished_tasks, 1);
  assert.equal(posture.explicit_opt_out_tasks, 1);

  await http(`/tasks/${created.id}/control`, { method: "POST", body: JSON.stringify({ action: "pause" }) });
  await http(`/tasks/${created.id}`, { method: "DELETE", body: JSON.stringify({}) });
  posture = await http("/target-gate/posture");
  assert.equal(posture.ungated_unfinished_tasks, 1);
  assert.equal(posture.explicit_opt_out_tasks, 1);

  const automatic = await http("/tasks", {
    method: "POST",
    body: JSON.stringify({ name: "auto gate demo", description: "auto gate demo", goal: "fixture" }),
  });
  posture = await http("/target-gate/posture");
  assert.equal(posture.ungated_unfinished_tasks, 2);
  assert.equal(posture.explicit_opt_out_tasks, 1);
  await http(`/tasks/${automatic.id}`, { method: "DELETE", body: JSON.stringify({}) });
  await assert.rejects(http("/tasks/missing", { method: "PATCH", body: JSON.stringify({ target_gate: false }) }));
  assert.deepEqual(events, Array(6).fill(TARGET_GATE_POSTURE_REFRESH_EVENT));
});

test("mock posture counts unfinished off tasks and only explicit opt-outs", () => {
  const tasks = [
    { status: "created", target_gate: false, target_gate_opt_out: false },
    { status: "paused", target_gate: false, target_gate_opt_out: true },
    { status: "running", target_gate: true, target_gate_opt_out: false },
    { status: "done", target_gate: false, target_gate_opt_out: true },
    { status: "failed", target_gate: false, target_gate_opt_out: true },
    { status: "timeout", target_gate: false, target_gate_opt_out: true },
  ];
  const posture = getMockTargetGatePosture(tasks);
  assert.equal(posture.ungated_unfinished_tasks, 2);
  assert.equal(posture.explicit_opt_out_tasks, 1);
  assert.match(posture.observed_at, /^\d{4}-\d{2}-\d{2}T/);
});

test("mock posture never reports false zero for an unfinished task with unknown gate", () => {
  assert.throws(() => getMockTargetGatePosture([{ status: "running" }]), /unknown target gate/i);
});

test("mock posture recomputes after gate changes and task removal", () => {
  const task = { status: "running", target_gate: true, target_gate_opt_out: false };
  const tasks = [task];
  assert.equal(getMockTargetGatePosture(tasks).ungated_unfinished_tasks, 0);
  task.target_gate = false;
  task.target_gate_opt_out = true;
  assert.equal(getMockTargetGatePosture(tasks).explicit_opt_out_tasks, 1);
  tasks.pop();
  assert.equal(getMockTargetGatePosture(tasks).ungated_unfinished_tasks, 0);
});

test("mock Turbo is counted on its own and its PATCH refreshes posture", async () => {
  const before = events.length;
  const created = await http("/tasks", {
    method: "POST",
    body: JSON.stringify({
      name: "turbo demo",
      description: "turbo demo",
      goal: "fixture",
      target_gate: true,
      turbo: true,
    }),
  });
  assert.equal(created.turbo, true);
  let posture = await http("/target-gate/posture");
  assert.equal(posture.turbo_unfinished_tasks, 1);
  assert.equal(posture.ungated_unfinished_tasks, 1);
  assert.equal(posture.explicit_opt_out_tasks, 1);

  const patched = await http(`/tasks/${created.id}`, { method: "PATCH", body: JSON.stringify({ turbo: false }) });
  assert.equal(patched.turbo, false);
  posture = await http("/target-gate/posture");
  assert.equal(posture.turbo_unfinished_tasks, 0);
  await http(`/tasks/${created.id}`, { method: "DELETE", body: JSON.stringify({}) });
  assert.deepEqual(events.slice(before), Array(3).fill(TARGET_GATE_POSTURE_REFRESH_EVENT));

  const plain = await http("/tasks", {
    method: "POST",
    body: JSON.stringify({ name: "plain", description: "plain", goal: "fixture" }),
  });
  assert.equal(plain.turbo, true);
  await http(`/tasks/${plain.id}`, { method: "DELETE", body: JSON.stringify({}) });

  const manual = await http("/tasks", {
    method: "POST",
    body: JSON.stringify({ name: "manual", description: "manual", goal: "fixture", turbo: false }),
  });
  assert.equal(manual.turbo, false);
  await http(`/tasks/${manual.id}`, { method: "DELETE", body: JSON.stringify({}) });
});

test("mock posture counts unfinished Turbo tasks independently of the gate", () => {
  const posture = getMockTargetGatePosture([
    { status: "running", target_gate: true, target_gate_opt_out: false, turbo: true },
    { status: "paused", target_gate: false, target_gate_opt_out: true, turbo: true },
    { status: "done", target_gate: true, target_gate_opt_out: false, turbo: true },
    { status: "created", target_gate: true, target_gate_opt_out: false },
  ]);
  assert.equal(posture.turbo_unfinished_tasks, 2);
  assert.equal(posture.ungated_unfinished_tasks, 1);
  assert.equal(posture.explicit_opt_out_tasks, 1);
});

test("mock bulk finding delete rejects an empty list without mutating", async () => {
  const before = structuredClone(await api.findings());

  await assert.rejects(api.bulkDeleteFindings([]), (error) => {
    assert.equal(error.status, 400);
    assert.equal(error.message, "no finding ids");
    return true;
  });

  assert.deepEqual(await api.findings(), before);
});

test("mock bulk finding delete rejects all non-positive ids without mutating", async () => {
  const before = structuredClone(await api.findings());

  await assert.rejects(api.bulkDeleteFindings(["0", "-1", "0"]), (error) => {
    assert.equal(error.status, 400);
    assert.equal(error.message, "no finding ids");
    return true;
  });

  assert.deepEqual(await api.findings(), before);
});

test("mock bulk finding delete filters and deduplicates numerically while preserving fixture ids", async () => {
  const response = await api.bulkDeleteFindings([" f-1 ", "1", "f-1", "0", "-1", "f-999", "999"]);

  assert.equal(response.deleted, 1);
  assert.equal(response.missing, 1);
  assert.deepEqual(response.results, [
    { id: "f-1", found: true },
    { id: "f-999", found: false },
  ]);
  const findings = await api.findings();
  assert.equal(
    findings.some((finding) => finding.id === "f-1"),
    false,
  );
});

test("mock bulk finding delete rejects 501 distinct ids without mutating", async () => {
  const ids = Array.from({ length: 501 }, (_, index) => String(index + 1));

  await assert.rejects(api.bulkDeleteFindings(ids), (error) => {
    assert.equal(error.status, 400);
    assert.equal(error.message, "too many finding ids: max 500");
    return true;
  });

  const findings = await api.findings();
  assert.equal(
    findings.some((finding) => finding.id === "f-2"),
    true,
  );
});

const send = (method, path, body) => http(path, { method, body: JSON.stringify(body) });
const status = (code) => (error) => error.status === code;

test("mock VPN profiles accept only the DNS that the server accepts", async () => {
  const config = "[Interface]\n[Peer]\n";
  const count = async () => (await http("/vpn/profiles")).profiles.length;
  const before = await count();
  const bad = [
    "not-an-ip",
    "1.1.1",
    "1.1.1.256",
    "01.1.1.1",
    "1.1.1.1.",
    "fe80::1%eth0",
    "::1]/x[",
    "1.1.1.1,",
    "1.1.1.1,1.1.1.1,1.1.1.1,1.1.1.1,1.1.1.1",
  ];
  for (const dns of bad) {
    await assert.rejects(send("POST", "/vpn/profiles", { label: "a", config, dns }), status(400), dns);
  }
  assert.equal(await count(), before);
  const created = await send("POST", "/vpn/profiles", { label: "a", config, dns: "1.1.1.1,2606:4700::1111" });
  assert.equal(created.dns, "1.1.1.1, 2606:4700::1111");
  const path = `/vpn/profiles/${created.id}`;
  for (const dns of bad) {
    await assert.rejects(send("PATCH", path, { label: "b", dns }), status(400), dns);
  }
  assert.deepEqual((await http("/vpn/profiles")).profiles.at(-1), created);
  assert.equal((await send("PATCH", path, { dns: "" })).dns, "");
  await send("DELETE", path, {});
});

test("mock Lockdown refuses another address for the active proxy", async () => {
  const add = (label, address) => send("POST", "/proxy-pool", { label, address });
  const active = await add("active", "http://a.example:3128");
  const other = await add("other", "http://b.example:3128");
  const path = `/proxy-pool/${active.id}`;
  await send("POST", `${path}/activate`, {});
  await send("PATCH", path, { address: "http://a2.example:3128" }); // allowed without Lockdown
  await send("PUT", "/vpn/options", { lockdown: true });
  const stored = async () => (await http("/proxy-pool")).entries.find((e) => e.id === active.id);
  const before = await stored();
  await assert.rejects(send("PATCH", path, { label: "moved", address: "http://a3.example:3128" }), status(409));
  assert.deepEqual(await stored(), before);
  assert.equal((await send("PATCH", path, { label: "same", address: "http://a2.example:3128" })).label, "same");
  await send("PATCH", `/proxy-pool/${other.id}`, { address: "http://b2.example:3128" });
  await assert.rejects(send("POST", `/proxy-pool/${other.id}/activate`, {}), status(409));
  await send("PUT", "/vpn/options", { lockdown: false });
});
