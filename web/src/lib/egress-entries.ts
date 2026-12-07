// The task egress card shows a bounded tail of the proxy's decisions. The
// backend caps the entries it reads (100 records / 256 KiB) and says so with
// entries_truncated; the card itself always shows the newest few, so a longer
// tail is a truncation the card must name, not a silent one. A display key
// must also survive two identical decisions in the same second: the content
// fields alone can collide, so the position in the list disambiguates them.

export const EGRESS_CARD_ENTRY_LIMIT = 10;

export interface EgressDisplayEntry {
  ts: string;
  host: string;
  port: number | string;
  protocol: string;
  bytes: number;
}

// egressDisplayEntries orders the entries newest-first, whether the backend
// appended them oldest- or newest-first, and bounds them to the card's list.
// cardTruncated is true when the card received more entries than it shows.
// The entry type stays generic: the card's rows render more fields than the
// key needs, and the helper must not narrow them away.
export function egressDisplayEntries<E extends EgressDisplayEntry>(
  entries: readonly E[],
): {
  recent: E[];
  cardTruncated: boolean;
} {
  const sorted = [...entries].sort((a, b) => b.ts.localeCompare(a.ts));
  return {
    recent: sorted.slice(0, EGRESS_CARD_ENTRY_LIMIT),
    cardTruncated: sorted.length > EGRESS_CARD_ENTRY_LIMIT,
  };
}

// egressEntryKey is the React key of one displayed entry: its content fields
// plus the position in the list, so two identical decisions recorded in the
// same second do not collide.
export function egressEntryKey<E extends EgressDisplayEntry>(entry: E, index: number): string {
  return `${entry.ts}-${entry.host}-${entry.port}-${entry.protocol}-${entry.bytes}-${index}`;
}
