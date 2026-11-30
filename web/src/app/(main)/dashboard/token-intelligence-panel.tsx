"use client";

import * as React from "react";

import { Card, CardContent } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { CacheStats, LearningInsight, RAGStats, TokenDiffResponse } from "@/lib/types";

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

export function TokenIntelligencePanel() {
  const [diff, setDiff] = React.useState<TokenDiffResponse | null>(null);
  const [rag, setRag] = React.useState<RAGStats | null>(null);
  const [cache, setCache] = React.useState<CacheStats | null>(null);
  const [insights, setInsights] = React.useState<LearningInsight[]>([]);
  const [busy, setBusy] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const [diffData, ragData, cacheData, learningData] = await Promise.all([
        api.tokenDiff(),
        api.ragStats(),
        api.cacheStats(),
        api.learningInsights(),
      ]);
      setDiff(diffData);
      setRag(ragData);
      setCache(cacheData);
      setInsights(learningData.insights ?? []);
    } catch {
      return;
    }
  }, []);

  React.useEffect(() => {
    void load();
    const timer = globalThis.setInterval(() => void load(), 15000);
    return () => globalThis.clearInterval(timer);
  }, [load]);

  const evaluate = async () => {
    setBusy(true);
    try {
      const result = await api.learningEvaluate();
      setInsights(result.insights ?? []);
      await load();
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card className="p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="text-xs font-semibold">{t("Token intelligence")}</div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={() => void evaluate()}
            className="rounded-md border px-2 py-1 text-[10px] text-muted-foreground hover:text-foreground disabled:opacity-50"
          >
            {t("Evaluate")}
          </button>
          <button
            type="button"
            onClick={() => void load()}
            className="rounded-md border px-2 py-1 text-[10px] text-muted-foreground hover:text-foreground"
          >
            {t("Refresh")}
          </button>
        </div>
      </div>
      <CardContent className="grid grid-cols-2 gap-3 p-0 md:grid-cols-4">
        <div className="space-y-1.5">
          <div className="text-[10px] font-semibold">{t("Local vs online diff")}</div>
          <Metric label={t("Calls")} value={fmt(diff?.summary?.calls ?? 0)} />
          <Metric label={t("Local tokens")} value={fmt(diff?.summary?.local_tokens ?? 0)} />
          <Metric label={t("Online tokens")} value={fmt(diff?.summary?.actual_tokens ?? 0)} />
          <Metric label={t("Avg delta")} value={`${(diff?.summary?.avg_delta_pct ?? 0).toFixed(2)}%`} />
          <Metric label={t("Avg saving")} value={`${(diff?.summary?.avg_saving_pct ?? 0).toFixed(2)}%`} />
        </div>
        <div className="space-y-1.5">
          <div className="text-[10px] font-semibold">{t("RAG local")}</div>
          <Metric label={t("Documents")} value={fmt(rag?.documents ?? 0)} />
          <Metric label={t("Chunks")} value={fmt(rag?.chunks ?? 0)} />
          <Metric label={t("Queries")} value={fmt(rag?.queries ?? 0)} />
          <Metric label={t("Cache hits")} value={fmt(rag?.cache_hits ?? 0)} />
        </div>
        <div className="space-y-1.5">
          <div className="text-[10px] font-semibold">{t("Prompt cache")}</div>
          <Metric label={t("Entries")} value={fmt(cache?.prompt?.entries ?? 0)} />
          <Metric label={t("Hits")} value={fmt(cache?.prompt?.hits ?? 0)} />
          <Metric label={t("Misses")} value={fmt(cache?.prompt?.misses ?? 0)} />
          <Metric label={t("Saved tokens")} value={fmt(cache?.prompt?.saved_tokens ?? 0)} />
        </div>
        <div className="space-y-1.5">
          <div className="text-[10px] font-semibold">{t("Learning insights")}</div>
          {insights.length === 0 ? (
            <div className="rounded-md border bg-muted/20 px-2 py-1.5 text-[10px] text-muted-foreground">
              {t("No insights yet")}
            </div>
          ) : (
            insights.slice(0, 5).map((insight) => (
              <div key={insight.id} className="rounded-md border bg-muted/20 px-2 py-1.5">
                <div className="text-[10px] font-medium">{insight.name}</div>
                <div className="text-[9px] text-muted-foreground">
                  {t("Score")}: {insight.confidence.toFixed(2)} · {insight.status}
                </div>
              </div>
            ))
          )}
        </div>
      </CardContent>
    </Card>
  );
}
