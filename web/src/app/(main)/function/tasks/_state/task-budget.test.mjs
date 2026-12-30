import assert from "node:assert/strict";
import test from "node:test";

process.env.NEXT_PUBLIC_MOCK = "1";
globalThis.window = {
  dispatchEvent: () => true,
  localStorage: { getItem: () => null },
  navigator: { languages: ["en"], language: "en" },
};

const { api } = await import("@/lib/api");
const { configuredBudget } = await import("./task-budget.ts");

test("configuredBudget shows only the limits a task sets", () => {
  const cases = [
    ["both set", { budget_tokens: 70000, budget_turns: 13 }, { tokens: 70000, turns: 13 }],
    ["tokens only", { budget_tokens: 70000, budget_turns: 0 }, { tokens: 70000, turns: null }],
    ["turns only", { budget_tokens: 0, budget_turns: 13 }, { tokens: null, turns: 13 }],
    ["both zero", { budget_tokens: 0, budget_turns: 0 }, null],
    ["fields missing", {}, null],
    ["one field missing", { budget_turns: 13 }, { tokens: null, turns: 13 }],
    ["null task", null, null],
    ["undefined task", undefined, null],
    ["both negative", { budget_tokens: -1, budget_turns: -5 }, null],
    ["negative tokens", { budget_tokens: -1, budget_turns: 13 }, { tokens: null, turns: 13 }],
  ];
  for (const [name, task, want] of cases) assert.deepEqual(configuredBudget(task), want, name);
});

test("mock create returns the budget fields on create, detail and list", async () => {
  const cases = [
    ["both", { budgetTokens: 70000, budgetTurns: 13 }, [70000, 13]],
    ["tokens only", { budgetTokens: 70000 }, [70000, 0]],
    ["turns only", { budgetTurns: 13 }, [0, 13]],
    ["unset", {}, [0, 0]],
  ];
  const limits = (task) => [task.budget_tokens, task.budget_turns];
  for (const [name, input, want] of cases) {
    const created = await api.createTask({ description: name, goal: name, ...input });
    assert.deepEqual(limits(created), want, `${name}: create`);
    assert.deepEqual(limits(await api.task(created.id)), want, `${name}: detail`);
    const { tasks } = await api.tasks();
    assert.deepEqual(limits(tasks.find((task) => task.id === created.id)), want, `${name}: list`);
  }
});
