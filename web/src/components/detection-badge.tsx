import { Badge } from "@/components/ui/badge";
import { detectionBadge } from "@/lib/finding-detections";
import type { DetectionSummary } from "@/lib/types";

// The detection state of a finding's latest run, for the Findings table and the task tab. `active` overrides a
// stale summary while the one lightweight poll already knows a run is in flight.
export function DetectionBadge({ summary, active = false }: { summary?: DetectionSummary | null; active?: boolean }) {
  const info = active ? { label: "Running", variant: "secondary" as const } : detectionBadge(summary);
  return (
    <Badge variant={info.variant} className="whitespace-nowrap" title="State of the latest detection run">
      {info.label}
    </Badge>
  );
}
