// Stagnation policy form state (issue #2055). The panel shows the quiet
// threshold in hours and the policy stores minutes, so the two conversions live
// here with the rule that keeps a save from changing a value nobody touched.

/** Hours shown for a stored minute threshold; 0 or absent is an empty field. */
export function hoursFromMinutes(minutes: number | undefined): string {
  if (!minutes || minutes <= 0) return "";
  return String(Math.round((minutes / 60) * 10) / 10);
}

export function minutesFromHours(value: string): number {
  const hours = Number(value);
  if (!Number.isFinite(hours) || hours <= 0) return 0;
  return Math.round(hours * 60);
}

/**
 * The quiet threshold to save. A stored 100 minutes renders as "1.7" hours, so
 * sending the rendered value back would store 102: an untouched field sends the
 * stored minutes unchanged, and only a field the operator actually edited is
 * converted.
 */
export function quietMinutesForSave(storedMinutes: number | undefined, typed: string): number {
  const stored = storedMinutes && storedMinutes > 0 ? storedMinutes : 0;
  if (typed === hoursFromMinutes(stored)) return stored;
  return minutesFromHours(typed);
}
