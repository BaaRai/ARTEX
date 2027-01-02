import { createReassessmentCoordinator } from "./task-reassessment.ts";
import assert from "node:assert/strict";
import test from "node:test";

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makeCoordinator() {
  const state = { plan: null, busy: false, err: "" };
  const coordinator = createReassessmentCoordinator({
    setPlan: (plan) => {
      state.plan = plan;
    },
    setBusy: (busy) => {
      state.busy = busy;
    },
    setErr: (err) => {
      state.err = err;
    },
  });
  return { state, coordinator };
}

const plan = (requestedAt) => ({ requested_at: requestedAt, items: [] });

test("an older GET resolving after a newer GET does not overwrite the newer plan", async () => {
  const { state, coordinator } = makeCoordinator();
  coordinator.beginTask("task-1");
  const first = deferred();
  const second = deferred();
  const p1 = coordinator.load("task-1", () => first.promise);
  const p2 = coordinator.load("task-1", () => second.promise);

  second.resolve(plan("fresh"));
  await p2;
  first.resolve(plan("stale"));
  await p1;

  assert.equal(state.plan.requested_at, "fresh");
});

test("a GET that started before a POST cannot overwrite the POST result", async () => {
  const { state, coordinator } = makeCoordinator();
  coordinator.beginTask("task-1");
  const get = deferred();
  const post = deferred();
  const loading = coordinator.load("task-1", () => get.promise);
  const requesting = coordinator.request("task-1", () => post.promise);
  assert.equal(state.busy, true);

  post.resolve(plan("from-post"));
  await requesting;
  assert.equal(state.busy, false);
  get.resolve(plan("stale-get"));
  await loading;

  assert.equal(state.plan.requested_at, "from-post");
});

test("task switch invalidates in-flight GET and POST responses and resets card state", async () => {
  const { state, coordinator } = makeCoordinator();
  coordinator.beginTask("task-1");
  const get = deferred();
  const post = deferred();
  const loading = coordinator.load("task-1", () => get.promise);
  const requesting = coordinator.request("task-1", () => post.promise);

  coordinator.beginTask("task-2");
  assert.equal(state.plan, null);
  assert.equal(state.busy, false);
  assert.equal(state.err, "");

  post.resolve(plan("old-post"));
  get.resolve(plan("old-get"));
  await Promise.all([requesting, loading]);
  assert.equal(state.plan, null);
});

test("only the latest of concurrent POSTs applies its result and clears busy", async () => {
  const { state, coordinator } = makeCoordinator();
  coordinator.beginTask("task-1");
  const first = deferred();
  const second = deferred();
  const p1 = coordinator.request("task-1", () => first.promise);
  const p2 = coordinator.request("task-1", () => second.promise);

  second.resolve(plan("second"));
  await p2;
  assert.equal(state.plan.requested_at, "second");
  assert.equal(state.busy, false);

  first.resolve(plan("first"));
  await p1;
  assert.equal(state.plan.requested_at, "second");
  assert.equal(state.busy, false);
});

test("GET failures surface an error and do not look like an empty plan", async () => {
  const { state, coordinator } = makeCoordinator();
  coordinator.beginTask("task-1");
  await coordinator.load("task-1", async () => {
    throw new Error("plan read failed");
  });
  assert.equal(state.plan, null);
  assert.equal(state.err, "plan read failed");

  await coordinator.load("task-1", async () => plan("loaded"));
  assert.equal(state.plan.requested_at, "loaded");
  assert.equal(state.err, "");
});

test("a failed refresh keeps the loaded plan and shows the error", async () => {
  const { state, coordinator } = makeCoordinator();
  coordinator.beginTask("task-1");
  await coordinator.load("task-1", async () => plan("prior"));
  await coordinator.load("task-1", async () => {
    throw new Error("refresh failed");
  });
  assert.equal(state.plan.requested_at, "prior");
  assert.equal(state.err, "refresh failed");

  await coordinator.load("task-1", async () => plan("recovered"));
  assert.equal(state.plan.requested_at, "recovered");
  assert.equal(state.err, "");
});
