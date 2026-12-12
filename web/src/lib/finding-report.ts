import { t } from "@/i18n";
import type { Finding } from "@/lib/types";

export function findingReportMarkdown(finding: Pick<Finding, "report" | "traffic_count">): string {
  if (!finding.report?.trim()) return "";

  const context = [t("HTTP excerpts are part of the report text. See linked traffic for original captured messages.")];
  if (finding.traffic_count === 0) context.push(t("No linked traffic"));
  else if (finding.traffic_count !== undefined) {
    context.push(t("Traffic evidence: {count}", { count: finding.traffic_count }));
  }

  return `> ${context.join(" ")}\n\n${finding.report}`;
}
