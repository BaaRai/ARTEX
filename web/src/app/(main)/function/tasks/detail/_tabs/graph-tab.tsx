"use client";

import { useQuery } from "@tanstack/react-query";

import { ExplorationGraph } from "@/components/exploration-graph";
import { ReadErrorNotice } from "@/components/read-error-notice";
import { Card, CardContent } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { api } from "@/lib/api";
import { POLL } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import type { Edge, TaskNode } from "@/lib/types";

const NO_NODES: TaskNode[] = [];
const NO_EDGES: Edge[] = [];

export function GraphTab({ taskId }: { taskId: string }) {
  const graph = useQuery({
    queryKey: queryKeys.explorationGraph(taskId),
    queryFn: () => api.explorationGraph(taskId),
    refetchInterval: 20000,
    ...POLL,
  });
  const nodes = graph.data?.nodes ?? NO_NODES;
  const edges = graph.data?.edges ?? NO_EDGES;

  return (
    <Card>
      <CardContent className="p-0">
        {graph.isError && (
          <div className="p-4">
            <ReadErrorNotice error={graph.error} onRetry={() => void graph.refetch()} />
          </div>
        )}
        {graph.data ? (
          <ExplorationGraph nodes={nodes} edges={edges} taskId={taskId} className="h-[72vh]" />
        ) : graph.isError ? null : (
          <Skeleton className="h-[72vh] w-full" />
        )}
      </CardContent>
    </Card>
  );
}
