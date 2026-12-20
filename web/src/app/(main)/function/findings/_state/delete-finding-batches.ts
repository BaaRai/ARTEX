// The server processes at most this many ids per request and ignores the rest
// (maxBulkFindingStatus in server/server.go).
export const MAX_DELETE_FINDINGS_BATCH = 500;

export type DeleteFindingsInBatchesResult = {
  deleted: number;
  processed: string[];
  error?: unknown;
};

export async function deleteFindingsInBatches(
  ids: readonly string[],
  deleteBatch: (batch: string[]) => Promise<{ deleted: number }>,
  onBatchDeleted: (batch: string[]) => void,
): Promise<DeleteFindingsInBatchesResult> {
  let deleted = 0;
  const processed: string[] = [];

  for (let start = 0; start < ids.length; start += MAX_DELETE_FINDINGS_BATCH) {
    const batch = ids.slice(start, start + MAX_DELETE_FINDINGS_BATCH);
    try {
      const result = await deleteBatch(batch);
      deleted += result.deleted;
    } catch (error) {
      return { deleted, processed, error };
    }
    processed.push(...batch);
    onBatchDeleted(batch);
  }

  return { deleted, processed };
}
