import { createTaskSheetReducer, initialCreateTaskSheetState } from "./create-task-sheet.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

process.env.NEXT_PUBLIC_MOCK = "0";
const { api, UnconfirmedTaskCreationError } = await import("@/lib/api");
const { loadWorkerMemoryProfiles } = await import("./worker-memory-profiles.ts");

test("createTask sends heavy explicitly and omits the standard profile", async (t) => {
  const requests = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    requests.push([url, init.method, JSON.parse(init.body)]);
    return Response.json(requests.length === 1 ? { id: "1", worker_memory_profile: "heavy" } : { id: "2" });
  });
  for (const workerMemoryProfile of ["heavy", "standard", undefined]) {
    await api.createTask({ description: "example", goal: "example", workerMemoryProfile });
  }
  assert.equal(requests.length, 3);
  assert.deepEqual(
    requests.map(([url]) => url),
    ["/api/tasks-heavy", "/api/tasks", "/api/tasks"],
  );
  for (const [, method] of requests) {
    assert.equal(method, "POST");
  }
  assert.equal(requests[0][2].worker_memory_profile, "heavy");
  for (const [, , body] of requests.slice(1)) assert.equal(Object.hasOwn(body, "worker_memory_profile"), false);
});

test("reopening verifies heavy again and ignores out-of-order capability responses", async (t) => {
  const pending = [];
  t.mock.method(globalThis, "fetch", (url) => {
    assert.equal(url, "/api/sandbox/worker-memory-profiles");
    return new Promise((resolve) => pending.push(resolve));
  });
  let state = initialCreateTaskSheetState;
  const sequence = { current: 0 };
  const notices = [];
  const dispatch = (action) => {
    state = createTaskSheetReducer(state, action);
  };
  const probe = () => loadWorkerMemoryProfiles(sequence, dispatch, (failed) => notices.push(failed));
  const enabled = () =>
    Response.json({ heavy_available: true, sandbox_required: true, standard_mib: 4096, heavy_mib: 8192 });
  dispatch({ type: "openChanged", open: true });
  const first = probe();
  pending.shift()(enabled());
  await first;
  dispatch({ type: "formFieldChanged", patch: { workerMemoryProfile: "heavy" } });
  const late = probe();
  assert.deepEqual(state.options.workerMemoryProfiles, { heavyAvailable: false });
  assert.equal(state.form.workerMemoryProfile, "heavy");
  dispatch({ type: "openChanged", open: false });
  dispatch({ type: "openChanged", open: true });
  assert.equal(state.options.workerMemoryProfiles.heavyAvailable, false);
  assert.equal(state.form.workerMemoryProfile, "heavy");
  const reopened = probe();
  pending.pop()(enabled());
  await reopened;
  pending.shift()(new Response(null, { status: 503 }));
  await late;
  assert.equal(state.options.workerMemoryProfiles.heavyMiB, 8192);
  assert.equal(state.form.workerMemoryProfile, "heavy");
  assert.deepEqual(notices, []);

  const staleSuccess = probe();
  const revoked = probe();
  pending.pop()(Response.json({ heavy_available: false }));
  await revoked;
  pending.shift()(enabled());
  await staleSuccess;
  assert.equal(state.form.workerMemoryProfile, "standard");
  assert.equal(state.options.workerMemoryProfiles.heavyAvailable, false);
  assert.deepEqual(notices, [false]);

  const recovered = probe();
  pending.shift()(enabled());
  await recovered;
  assert.equal(state.options.workerMemoryProfiles.heavyAvailable, true);
  assert.equal(state.form.workerMemoryProfile, "standard");

  dispatch({ type: "formFieldChanged", patch: { workerMemoryProfile: "heavy" } });
  const failed = probe();
  pending.shift()(new Response(null, { status: 503 }));
  await failed;
  assert.equal(state.options.workerMemoryProfiles.heavyAvailable, false);
  assert.equal(state.form.workerMemoryProfile, "standard");
  assert.deepEqual(notices, [false, true]);
});

test("heavy requires valid memory limits and explicit sandbox enforcement", async (t) => {
  const replies = [
    { sandbox_required: true },
    { sandbox_required: true, standard_mib: 2048, heavy_mib: 2048 },
    { sandbox_required: true, standard_mib: 0, heavy_mib: 4096 },
    { sandbox_required: true, standard_mib: 128, heavy_mib: 511 },
    { sandbox_required: true, standard_mib: 2048, heavy_mib: 32769 },
    { sandbox_required: true, standard_mib: 2048, heavy_mib: "4096" },
    { sandbox_required: false, standard_mib: 2048, heavy_mib: 4096 },
    { sandbox_required: "false", standard_mib: 2048, heavy_mib: 4096 },
    { standard_mib: 2048, heavy_mib: 4096 },
  ];
  t.mock.method(globalThis, "fetch", async () => Response.json({ heavy_available: true, ...replies.shift() }));
  let state = initialCreateTaskSheetState;
  const dispatch = (action) => {
    state = createTaskSheetReducer(state, action);
  };
  const warnings = [];
  const count = replies.length;
  for (let i = 0; i < count; i++) {
    await loadWorkerMemoryProfiles({ current: 0 }, dispatch, (failed) => warnings.push(failed));
    assert.equal(state.options.workerMemoryProfiles.heavyAvailable, false);
  }
  assert.deepEqual(warnings, Array(count).fill(true));
});

test("a stale heavy selection never retries as standard or accepts an unconfirmed profile", async (t) => {
  const replies = [
    new Response(null, { status: 404 }),
    Response.json({ id: "1" }),
    Response.json({ id: "2", worker_memory_profile: "standard" }),
  ];
  const urls = [];
  t.mock.method(globalThis, "fetch", async (url) => {
    urls.push(url);
    return replies.shift();
  });
  for (let i = 0; i < 3; i++) {
    await assert.rejects(api.createTask({ description: "example", goal: "example", workerMemoryProfile: "heavy" }));
  }
  assert.deepEqual(urls, ["/api/tasks-heavy", "/api/tasks-heavy", "/api/tasks-heavy"]);
});

test("a heavy retry waits for verification and a timeout releases the draft", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let signal;
  let respond;
  t.mock.method(globalThis, "fetch", (_url, init) => {
    signal = init.signal;
    return new Promise((resolve) => {
      respond = resolve;
    });
  });
  let state = initialCreateTaskSheetState;
  const dispatch = (action) => {
    state = createTaskSheetReducer(state, action);
  };
  dispatch({ type: "workerMemoryProfilesLoaded", heavyAvailable: true });
  dispatch({ type: "formFieldChanged", patch: { workerMemoryProfile: "heavy" } });
  const warnings = [];
  const request = loadWorkerMemoryProfiles({ current: 0 }, dispatch, (failed) => warnings.push(failed));
  assert.equal(state.options.workerMemoryProfiles.heavyAvailable, false);
  assert.equal(state.form.workerMemoryProfile, "heavy");
  await Promise.resolve();
  t.mock.timers.tick(7999);
  assert.equal(signal.aborted, false);
  t.mock.timers.tick(1);
  assert.equal(signal.aborted, true);
  await request;
  respond(Response.json({ heavy_available: true }));
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(state.options.workerMemoryProfiles.heavyAvailable, false);
  assert.equal(state.form.workerMemoryProfile, "standard");
  assert.deepEqual(warnings, [true]);
});

test("only a successful creation with a broken body is unconfirmed", async (t) => {
  const input = { description: "sample", goal: "demo" };
  const broken = (status) =>
    new Response(new ReadableStream({ start: (controller) => controller.error(new TypeError("interrupted")) }), {
      status,
    });
  const replies = [broken(201), broken(201), broken(409)];
  const fetch = t.mock.method(globalThis, "fetch", async () => {
    if (!replies.length) throw new TypeError("offline");
    return replies.shift();
  });
  await assert.rejects(api.createTask(input), UnconfirmedTaskCreationError);
  await assert.rejects(api.createTask({ ...input, workerMemoryProfile: "heavy" }), UnconfirmedTaskCreationError);
  await assert.rejects(api.createTask(input), { name: "ApiError", status: 409 });
  await assert.rejects(api.createTask(input), { name: "TypeError", message: "offline" });
  assert.equal(fetch.mock.callCount(), 4);
});

test("an unreadable or invalid 2xx task response warns before retrying without another POST", async (t) => {
  const replies = [
    new Response("", { status: 201 }),
    new Response("{", { status: 200 }),
    Response.json({ worker_memory_profile: "heavy" }),
    Response.json({ id: " ", worker_memory_profile: "heavy" }),
    new Response(null, { status: 204 }),
    Response.json({ id: "1", worker_memory_profile: "heavy" }),
  ];
  const urls = [];
  t.mock.method(globalThis, "fetch", async (url) => {
    urls.push(url);
    return replies.shift();
  });
  for (const workerMemoryProfile of ["heavy", "standard", "heavy", "heavy", "standard", "standard"]) {
    await assert.rejects(
      api.createTask({ description: "sample", goal: "demo", workerMemoryProfile }),
      /Check the task list before retrying/,
    );
  }
  assert.deepEqual(urls, [
    "/api/tasks-heavy",
    "/api/tasks",
    "/api/tasks-heavy",
    "/api/tasks-heavy",
    "/api/tasks",
    "/api/tasks",
  ]);
});

test("createTask sends a budgeted task to its own route, heavy or not", async (t) => {
  const requests = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const body = JSON.parse(init.body);
    requests.push([url, body]);
    return Response.json({ id: String(requests.length), worker_memory_profile: body.worker_memory_profile });
  });
  await api.createTask({ description: "example", goal: "example", budgetTokens: 1000 });
  await api.createTask({ description: "example", goal: "example", budgetTurns: 5, workerMemoryProfile: "heavy" });
  await api.createTask({ description: "example", goal: "example", budgetTokens: 0, budgetTurns: 0 });
  assert.deepEqual(
    requests.map(([url]) => url),
    ["/api/tasks/with-budget", "/api/tasks/with-budget", "/api/tasks"],
  );
  assert.equal(requests[0][1].budget_tokens, 1000);
  assert.equal(requests[1][1].budget_turns, 5);
  assert.equal(requests[1][1].worker_memory_profile, "heavy");
});
