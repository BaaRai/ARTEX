"use client";

import { keepPreviousData, useQuery } from "@tanstack/react-query";

import { ExplorationGraph } from "@/components/exploration-graph";
import { Card, CardContent } from "@/components/ui/card";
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
    placeholderData: keepPreviousData,
    refetchInterval: 20000,
    ...POLL,
  }).data;
  const nodes = graph?.nodes ?? NO_NODES;
  const edges = graph?.edges ?? NO_EDGES;

  return (
    <Card>
      <CardContent className="p-0">
        <ExplorationGraph nodes={nodes} edges={edges} className="h-[72vh]" />
      </CardContent>
    </Card>
  );
}
