import type { Task } from "@/lib/types";

/** Limits configured on a task. null means that field uses the server default. */
export interface ConfiguredBudget {
  tokens: number | null;
  turns: number | null;
}

/**
 * The limits to show for a task, or null when it sets neither (0, or absent on
 * older servers). These are the configured values, not what remains.
 */
export function configuredBudget(
  task: Pick<Task, "budget_tokens" | "budget_turns"> | null | undefined,
): ConfiguredBudget | null {
  const limit = (value: number | undefined) => (value !== undefined && value > 0 ? value : null);
  const tokens = limit(task?.budget_tokens);
  const turns = limit(task?.budget_turns);
  return tokens === null && turns === null ? null : { tokens, turns };
}
