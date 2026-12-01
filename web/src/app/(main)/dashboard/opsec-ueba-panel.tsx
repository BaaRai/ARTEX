"use client";

import * as React from "react";

import { Card, CardContent } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { OpsecAssessment, OpsecUebaStats, UEBAAnomaly, UEBAIncident } from "@/lib/types";

function fmt(value: number): string {
  return Math.round(value).toLocaleString();
}

function Metric({ label, value }: { label: string; value: string | number }) {
  return (
    <div className="rounded-md border bg-muted/20 px-2 py-1.5">
      <div className="text-[9px] uppercase text-muted-foreground">{label}</div>
      <div className="font-mono text-xs font-semibold tabular-nums">{value}</div>
    </div>
  );
}

export function OpsecUebaPanel() {
  const [stats, setStats] = React.useState<OpsecUebaStats | null>(null);
  const [assessment, setAssessment] = React.useState<OpsecAssessment | null>(null);
  const [anomalies, setAnomalies] = React.useState<UEBAAnomaly[]>([]);
  const [incidents, setIncidents] = React.useState<UEBAIncident[]>([]);

  const load = React.useCallback(async () => {
    try {
      const [statsData, assessmentsData, anomaliesData, incidentsData] = await Promise.all([
        api.opsecStats(),
        api.opsecAssessments(),
        api.uebaAnomalies(),
        api.uebaIncidents(),
      ]);
      setStats(statsData);
      setAssessment(assessmentsData.assessments?.[0] ?? null);
      setAnomalies(anomaliesData.anomalies ?? []);
      setIncidents(incidentsData.incidents ?? []);
    } catch {
      return;
    }
  }, []);

  React.useEffect(() => {
    void load();
    const timer = globalThis.setInterval(() => void load(), 15000);
    return () => globalThis.clearInterval(timer);
  }, [load]);

  return (
    <Card className="p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="text-xs font-semibold">{t("OPSEC / UEBA")}</div>
        <button
          type="button"
          onClick={() => void load()}
          className="rounded-md border px-2 py-1 text-[10px] text-muted-foreground hover:text-foreground"
        >
          {t("Refresh")}
        </button>
      </div>
      <CardContent className="grid grid-cols-2 gap-3 p-0 lg:grid-cols-4">
        <div className="space-y-1.5">
          <div className="text-[10px] font-semibold">{t("Offsec posture")}</div>
          {assessment ? (
            <>
              <Metric label={t("Risk score")} value={`${assessment.score}/100`} />
              <Metric label={t("Posture level")} value={assessment.level} />
              <Metric label={t("Signals seen")} value={fmt(stats?.signals ?? 0)} />
              <Metric label={t("Canaries")} value={fmt(stats?.canaries ?? 0)} />
            </>
          ) : (
            <div className="rounded-md border bg-muted/20 px-2 py-1.5 text-[10px] text-muted-foreground">
              {t("No posture data")}
            </div>
          )}
        </div>
        <div className="space-y-1.5">
          <div className="text-[10px] font-semibold">{t("Behavior analytics")}</div>
          <Metric label={t("UEBA anomalies")} value={fmt(stats?.anomalies ?? 0)} />
          <Metric label={t("Canary hits")} value={fmt(stats?.canary_hits ?? 0)} />
          <Metric label={t("Open incidents")} value={fmt(stats?.open_incidents ?? 0)} />
          <Metric label={t("Events")} value={fmt(stats?.events ?? 0)} />
          <Metric label={t("Baselines")} value={fmt(stats?.baselines ?? 0)} />
        </div>
        <div className="space-y-1.5">
          <div className="text-[10px] font-semibold">{t("Top findings")}</div>
          {(assessment?.dimensions ?? []).length === 0 ? (
            <div className="rounded-md border bg-muted/20 px-2 py-1.5 text-[10px] text-muted-foreground">
              {t("No posture data")}
            </div>
          ) : (
            (assessment?.dimensions ?? []).slice(0, 5).map((dimension) => (
              <div key={dimension.name} className="rounded-md border bg-muted/20 px-2 py-1.5">
                <div className="text-[10px] font-medium">{dimension.name}</div>
                <div className="text-[9px] text-muted-foreground">
                  {t("Score")}: {dimension.score} · {dimension.level}
                </div>
              </div>
            ))
          )}
        </div>
        <div className="space-y-1.5">
          <div className="text-[10px] font-semibold">{t("Recent UEBA")}</div>
          {anomalies.length === 0 && incidents.length === 0 ? (
            <div className="rounded-md border bg-muted/20 px-2 py-1.5 text-[10px] text-muted-foreground">
              {t("No anomalies yet")}
            </div>
          ) : (
            incidents.slice(0, 3).map((incident) => (
              <div key={incident.id} className="rounded-md border bg-muted/20 px-2 py-1.5">
                <div className="text-[10px] font-medium">{incident.title}</div>
                <div className="text-[9px] text-muted-foreground">
                  {incident.severity} · {incident.confidence.toFixed(2)}
                </div>
              </div>
            ))
          )}
          {anomalies.slice(0, 2).map((anomaly) => (
            <div key={anomaly.id} className="rounded-md border bg-muted/20 px-2 py-1.5">
              <div className="text-[10px] font-medium">{anomaly.title}</div>
              <div className="text-[9px] text-muted-foreground">
                {anomaly.kind} · {anomaly.severity}
              </div>
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}
