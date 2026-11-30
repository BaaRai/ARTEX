"use client";

import * as React from "react";

import {
  ActivityIcon,
  AlertCircleIcon,
  CheckCircle2Icon,
  ClockIcon,
  LayersIcon,
  type LucideIcon,
  RefreshCwIcon,
  ShieldIcon,
  TargetIcon,
  TrendingUpIcon,
} from "lucide-react";
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { type ChartConfig, ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart";
import { Progress } from "@/components/ui/progress";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api, type MitreDashboardBucket, type MitreDashboardData, type MitreDashboardFramework } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";

const STE = {
  title: "MITRE MAP STATUS",
  subtitle: "Show live map data for all MITRE frameworks.",
  format: "ASD-STE100",
  formatHint: "Controlled text",
  live: "LIVE 10 S",
  refresh: "Refresh data",
  lastData: "LAST DATA",
  loadFail: "LOAD FAIL. Check API. Retry.",
  retry: "Retry",
  loading: "LOAD DATA...",
  noData: "NO MAP RECORD.",
  all: "ALL",
  mapCount: "MAP COUNT",
  mapCountTotal: "TOTAL MAP COUNT",
  frameworksActive: "FRAMEWORKS ACTIVE",
  profileCount: "PROFILE COUNT",
  mapCountConfirmed: "MAP COUNT CONFIRMED",
  objectCountDistinct: "OBJECT COUNT DISTINCT",
  mapCountHighConfidence: "MAP COUNT HIGH CONF.",
  mapCountByFramework: "MAP COUNT BY FRAMEWORK",
  mapCountByDay: "MAP COUNT BY DAY",
  mapCountByStatus: "MAP COUNT BY STATUS",
  mapCountBySource: "MAP COUNT BY SOURCE",
  mapCountBySegment: "MAP COUNT BY SEGMENT",
  recentMapRecords: "RECENT MAP RECORDS",
  summary: "STE SUMMARY",
  share: "SHARE OF MAP COUNT",
  lastMap: "LAST MAP",
  framework: "FRAMEWORK",
  object: "OBJECT",
  status: "STATUS",
  source: "SOURCE",
  time: "TIME",
  noteIcs: "ICS tab shows ICS maps in ATT&CK. Do not add this count to the total.",
} as const;

const FRAMEWORK_TABS = [
  { value: "overview", label: STE.all, icon: LayersIcon },
  { value: "attack", label: "ATT&CK", icon: TargetIcon },
  { value: "attack-ics", label: "ATT&CK ICS", icon: TargetIcon },
  { value: "emb3d", label: "EMB3D", icon: LayersIcon },
  { value: "d3fend", label: "D3FEND", icon: ShieldIcon },
  { value: "atlas", label: "ATLAS", icon: ActivityIcon },
  { value: "fight", label: "FiGHT", icon: ActivityIcon },
  { value: "engage", label: "Engage", icon: ActivityIcon },
  { value: "capec", label: "CAPEC", icon: TargetIcon },
] as const;

const activityChartConfig = {
  count: { label: STE.mapCount, color: "hsl(217 91% 60%)" },
} satisfies ChartConfig;

const numberFormat = new Intl.NumberFormat("en-US");

function formatTime(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "-" : date.toLocaleTimeString();
}

function percentage(value: number, total: number): number {
  return total > 0 ? Math.min(100, Math.round((value / total) * 100)) : 0;
}

function mergeBuckets(frameworks: MitreDashboardFramework[], field: "statuses" | "sources"): MitreDashboardBucket[] {
  const merged = new Map<string, number>();
  for (const framework of frameworks) {
    if (framework.key === "attack-ics") continue;
    for (const bucket of framework[field]) {
      merged.set(bucket.label, (merged.get(bucket.label) ?? 0) + bucket.count);
    }
  }
  return Array.from(merged, ([label, count]) => ({ label, count })).sort((a, b) => b.count - a.count);
}

function aggregateDaily(frameworks: MitreDashboardFramework[]): MitreDashboardBucket[] {
  const merged = new Map<string, number>();
  for (const framework of frameworks) {
    if (framework.key === "attack-ics") continue;
    for (const bucket of framework.daily) {
      merged.set(bucket.label, (merged.get(bucket.label) ?? 0) + bucket.count);
    }
  }
  return Array.from(merged, ([label, count]) => ({ label, count }))
    .sort((a, b) => a.label.localeCompare(b.label))
    .slice(-14);
}

function Metric({ icon: Icon, label, value }: { icon: LucideIcon; label: string; value: string }) {
  return (
    <div className="rounded-xl border border-border/70 bg-background/60 p-3 shadow-sm">
      <div className="flex items-center gap-2 font-medium text-[11px] text-muted-foreground">
        <Icon className="size-3.5" />
        {label}
      </div>
      <div className="mt-2 font-semibold text-xl tracking-tight">{value}</div>
    </div>
  );
}

function DailyChart({ daily }: { daily: MitreDashboardBucket[] }) {
  return (
    <ChartContainer config={activityChartConfig} className="h-48 w-full">
      <BarChart data={daily} margin={{ left: 0, right: 8, top: 8, bottom: 0 }}>
        <CartesianGrid vertical={false} strokeDasharray="3 3" />
        <XAxis dataKey="label" tickLine={false} axisLine={false} tickMargin={8} minTickGap={24} />
        <YAxis allowDecimals={false} tickLine={false} axisLine={false} width={32} />
        <ChartTooltip cursor={false} content={<ChartTooltipContent indicator="dot" />} />
        <Bar dataKey="count" fill="var(--color-count)" radius={[4, 4, 0, 0]} />
      </BarChart>
    </ChartContainer>
  );
}

function BucketPanel({ title, buckets }: { title: string; buckets: MitreDashboardBucket[] }) {
  const max = Math.max(1, ...buckets.map((bucket) => bucket.count));
  return (
    <div className="rounded-xl border border-border/70 bg-background/50 p-3">
      <div className="mb-3 font-semibold text-xs">{title}</div>
      {buckets.length === 0 ? (
        <p className="text-[11px] text-muted-foreground">{STE.noData}</p>
      ) : (
        <div className="space-y-2.5">
          {buckets.slice(0, 6).map((bucket) => (
            <div key={`${title}-${bucket.label}`} className="space-y-1">
              <div className="flex items-center justify-between gap-2 text-[11px]">
                <span className="truncate text-muted-foreground">{bucket.label}</span>
                <span className="font-semibold tabular-nums">{numberFormat.format(bucket.count)}</span>
              </div>
              <Progress value={(bucket.count / max) * 100} className="h-1.5" />
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function ActivityList({ items }: { items: MitreDashboardData["recent_activity"] }) {
  if (items.length === 0) {
    return <p className="py-6 text-center text-muted-foreground text-xs">{STE.noData}</p>;
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[560px] border-collapse text-left text-[11px]">
        <thead className="border-border/70 border-b text-[9px] text-muted-foreground uppercase tracking-wide">
          <tr>
            <th className="px-2 py-1.5 font-medium">{STE.framework}</th>
            <th className="px-2 py-1.5 font-medium">{STE.object}</th>
            <th className="px-2 py-1.5 font-medium">{STE.status}</th>
            <th className="px-2 py-1.5 font-medium">{STE.source}</th>
            <th className="px-2 py-1.5 font-medium">{STE.time}</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border/60">
          {items.map((item) => {
            const label = FRAMEWORK_TABS.find((tab) => tab.value === item.framework)?.label ?? item.framework;
            return (
              <tr key={`${item.framework}-${item.object_id}-${item.task_id}-${item.created_at}`}>
                <td className="px-2 py-2 font-medium">{label}</td>
                <td className="max-w-[240px] truncate px-2 py-2">{item.object || item.object_id}</td>
                <td className="px-2 py-2">
                  <Badge variant={item.status === "confirmed" ? "default" : "outline"} className="text-[9px]">
                    {item.status}
                  </Badge>
                </td>
                <td className="px-2 py-2 text-muted-foreground">{item.source || "manual"}</td>
                <td className="px-2 py-2 text-muted-foreground tabular-nums">{formatTime(item.created_at)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function SteSummary({ data, framework }: { data: MitreDashboardData; framework?: MitreDashboardFramework }) {
  const lines = framework
    ? [
        `${framework.label} map count is ${numberFormat.format(framework.mappings)}.`,
        `Distinct object count is ${numberFormat.format(framework.distinct_objects)}.`,
        `Confirmed map count is ${numberFormat.format(framework.confirmed)}.`,
        `High confidence map count is ${numberFormat.format(framework.high_confidence)}.`,
        `Last map time is ${framework.last_mapped_at ? formatTime(framework.last_mapped_at) : "-"}.`,
      ]
    : [
        `Total map count is ${numberFormat.format(data.total_mappings)}.`,
        `Active framework count is ${numberFormat.format(data.active_frameworks)}.`,
        `Profile count is ${numberFormat.format(data.total_profiles)}.`,
        `Recent map record count is ${numberFormat.format(data.recent_activity.length)}.`,
        `Last data time is ${formatTime(data.generated_at)}.`,
      ];
  return (
    <div className="rounded-xl border border-emerald-500/20 bg-emerald-500/5 p-3">
      <div className="mb-2 font-semibold text-xs">{STE.summary}</div>
      <ul className="space-y-1 text-[11px] text-muted-foreground">
        {lines.map((line) => (
          <li key={line}>{line}</li>
        ))}
      </ul>
    </div>
  );
}

function FrameworkCard({ framework, total }: { framework: MitreDashboardFramework; total: number }) {
  const share = percentage(framework.mappings, total);
  return (
    <div className="rounded-xl border border-border/70 bg-background/50 p-3 shadow-sm transition-colors hover:border-foreground/20">
      <div className="min-w-0">
        <div className="truncate font-semibold text-xs">{framework.label}</div>
        <div className="mt-0.5 text-[9px] text-muted-foreground uppercase tracking-wide">{STE.framework}</div>
      </div>
      <div className="mt-3 flex items-end justify-between gap-2">
        <div>
          <div className="font-semibold text-2xl tracking-tight">{numberFormat.format(framework.mappings)}</div>
          <div className="mt-1 text-[9px] text-muted-foreground uppercase tracking-wide">{STE.mapCount}</div>
        </div>
        <Badge variant="outline" className="shrink-0 text-[10px] tabular-nums">
          {share}%
        </Badge>
      </div>
      <Progress value={share} className="mt-3 h-1.5" />
      <div className="mt-3 flex items-center justify-between text-[10px] text-muted-foreground">
        <span className="uppercase tracking-wide">{STE.lastMap}</span>
        <span className="tabular-nums">{framework.last_mapped_at ? formatTime(framework.last_mapped_at) : "-"}</span>
      </div>
    </div>
  );
}

function FrameworkDashboard({ framework, data }: { framework: MitreDashboardFramework; data: MitreDashboardData }) {
  const recent = data.recent_activity.filter((item) => item.framework === framework.key).slice(0, 8);
  return (
    <div className="space-y-3 pt-3">
      <div className="grid grid-cols-2 gap-2 lg:grid-cols-4">
        <Metric icon={TargetIcon} label={STE.mapCount} value={numberFormat.format(framework.mappings)} />
        <Metric
          icon={LayersIcon}
          label={STE.objectCountDistinct}
          value={numberFormat.format(framework.distinct_objects)}
        />
        <Metric
          icon={CheckCircle2Icon}
          label={STE.mapCountConfirmed}
          value={numberFormat.format(framework.confirmed)}
        />
        <Metric
          icon={TrendingUpIcon}
          label={STE.mapCountHighConfidence}
          value={numberFormat.format(framework.high_confidence)}
        />
      </div>
      <SteSummary data={data} framework={framework} />
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)]">
        <div className="rounded-xl border border-border/70 bg-background/50 p-3">
          <div className="mb-2 font-semibold text-xs">{STE.mapCountByDay}</div>
          <DailyChart daily={[...framework.daily].reverse()} />
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-1">
          <BucketPanel title={STE.mapCountByStatus} buckets={framework.statuses} />
          <BucketPanel title={STE.mapCountBySource} buckets={framework.sources} />
          <BucketPanel title={STE.mapCountBySegment} buckets={framework.segments} />
        </div>
      </div>
      {framework.key === "attack-ics" ? (
        <div className="rounded-lg border border-sky-500/20 bg-sky-500/5 px-3 py-2 text-[11px] text-muted-foreground">
          {STE.noteIcs}
        </div>
      ) : null}
      <div className="rounded-xl border border-border/70 bg-background/50 p-3">
        <div className="mb-1 flex items-center justify-between">
          <div className="font-semibold text-xs">{STE.recentMapRecords}</div>
          <Badge variant="outline" className="text-[10px]">
            {recent.length}
          </Badge>
        </div>
        <ActivityList items={recent} />
      </div>
    </div>
  );
}

function OverviewDashboard({ data }: { data: MitreDashboardData }) {
  const baseFrameworks = data.frameworks.filter((framework) => framework.key !== "attack-ics");
  const confirmed = baseFrameworks.reduce((sum, framework) => sum + framework.confirmed, 0);
  const daily = aggregateDaily(data.frameworks);
  return (
    <div className="space-y-3 pt-3">
      <div className="grid grid-cols-2 gap-2 lg:grid-cols-4">
        <Metric icon={TargetIcon} label={STE.mapCountTotal} value={numberFormat.format(data.total_mappings)} />
        <Metric
          icon={ShieldIcon}
          label={STE.frameworksActive}
          value={`${data.active_frameworks}/${baseFrameworks.length}`}
        />
        <Metric icon={LayersIcon} label={STE.profileCount} value={numberFormat.format(data.total_profiles)} />
        <Metric icon={CheckCircle2Icon} label={STE.mapCountConfirmed} value={numberFormat.format(confirmed)} />
      </div>
      <SteSummary data={data} />
      <div>
        <div className="mb-2 font-semibold text-xs">{STE.mapCountByFramework}</div>
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
          {data.frameworks.map((framework) => (
            <FrameworkCard key={framework.key} framework={framework} total={data.total_mappings} />
          ))}
        </div>
      </div>
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)]">
        <div className="rounded-xl border border-border/70 bg-background/50 p-3">
          <div className="mb-2 font-semibold text-xs">{STE.mapCountByDay}</div>
          <DailyChart daily={daily} />
        </div>
        <BucketPanel title={STE.mapCountByStatus} buckets={mergeBuckets(data.frameworks, "statuses")} />
      </div>
      <div className="rounded-xl border border-border/70 bg-background/50 p-3">
        <div className="mb-1 flex items-center justify-between">
          <div className="font-semibold text-xs">{STE.recentMapRecords}</div>
          <Badge variant="outline" className="text-[10px]">
            {data.recent_activity.length}
          </Badge>
        </div>
        <ActivityList items={data.recent_activity} />
      </div>
    </div>
  );
}

function LoadingState() {
  return (
    <div className="space-y-3 pt-3">
      <div className="flex items-center gap-2 text-[11px] text-muted-foreground">
        <span className="size-1.5 animate-pulse rounded-full bg-emerald-500" />
        {STE.loading}
      </div>
      <div className="grid grid-cols-2 gap-2 lg:grid-cols-4">
        {["map-count", "framework-count", "profile-count", "confirmed-count"].map((key) => (
          <div key={key} className="h-20 animate-pulse rounded-xl border border-border/70 bg-muted/30" />
        ))}
      </div>
      <div className="h-48 animate-pulse rounded-xl border border-border/70 bg-muted/30" />
      <div className="h-32 animate-pulse rounded-xl border border-border/70 bg-muted/30" />
    </div>
  );
}

function EmptyState() {
  return <div className="py-12 text-center text-muted-foreground text-xs">{STE.noData}</div>;
}

export function MitreDashboardPanel() {
  const [data, setData] = React.useState<MitreDashboardData | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [refreshing, setRefreshing] = React.useState(false);
  const [error, setError] = React.useState("");
  const [updatedAt, setUpdatedAt] = React.useState("");

  const load = React.useCallback(async (manual = false) => {
    if (manual) setRefreshing(true);
    try {
      const next = await api.mitreDashboard();
      setData(next);
      setUpdatedAt(new Date().toISOString());
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : STE.loadFail);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
    return setVisibleInterval(() => void load(), 10000);
  }, [load]);

  function renderDashboard() {
    if (loading && !data) return <LoadingState />;
    if (!data) return <EmptyState />;
    return (
      <Tabs defaultValue="overview">
        <div className="no-scrollbar min-w-0 overflow-x-auto">
          <TabsList variant="default" className="min-w-max">
            {FRAMEWORK_TABS.map((tab) => {
              const Icon = tab.icon;
              const framework = data.frameworks.find((item) => item.key === tab.value);
              return (
                <TabsTrigger key={tab.value} value={tab.value} className="text-xs">
                  <Icon className="size-3.5" />
                  {tab.label}
                  {framework ? (
                    <span className="ml-1 inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-muted px-1 font-semibold text-[9px] text-muted-foreground tabular-nums">
                      {framework.mappings > 99 ? "99+" : framework.mappings}
                    </span>
                  ) : null}
                </TabsTrigger>
              );
            })}
          </TabsList>
        </div>
        <TabsContent value="overview" className="mt-0">
          <OverviewDashboard data={data} />
        </TabsContent>
        {FRAMEWORK_TABS.filter((tab) => tab.value !== "overview").map((tab) => {
          const framework = data.frameworks.find((item) => item.key === tab.value);
          return (
            <TabsContent key={tab.value} value={tab.value} className="mt-0">
              {framework ? <FrameworkDashboard framework={framework} data={data} /> : <EmptyState />}
            </TabsContent>
          );
        })}
      </Tabs>
    );
  }

  return (
    <Card className="overflow-hidden border-border/80 bg-card/60 shadow-sm">
      <CardHeader className="flex flex-row items-start justify-between gap-3 px-4 pt-4 pb-2">
        <div className="min-w-0">
          <div className="flex items-center gap-2 font-semibold text-xs">
            <ShieldIcon className="size-4 text-muted-foreground" />
            {STE.title}
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-2">
            <p className="text-[11px] text-muted-foreground">{STE.subtitle}</p>
            <Badge
              variant="outline"
              className="h-5 border-emerald-500/30 bg-emerald-500/5 px-1.5 text-[9px] text-emerald-600 tracking-wide dark:text-emerald-400"
            >
              {STE.format}
            </Badge>
            <span className="text-[9px] text-muted-foreground uppercase tracking-wide">{STE.formatHint}</span>
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <span className="hidden items-center gap-1.5 text-[10px] text-muted-foreground sm:flex">
            <span className="size-1.5 rounded-full bg-emerald-500" />
            {STE.live}
          </span>
          {updatedAt ? (
            <span className="hidden items-center gap-1 text-[10px] text-muted-foreground md:flex">
              <ClockIcon className="size-3" />
              {STE.lastData} {formatTime(updatedAt)}
            </span>
          ) : null}
          <Button size="icon" variant="ghost" className="size-7" onClick={() => void load(true)} disabled={refreshing}>
            <RefreshCwIcon className={`size-3.5 ${refreshing ? "animate-spin" : ""}`} />
            <span className="sr-only">{STE.refresh}</span>
          </Button>
        </div>
      </CardHeader>
      <CardContent className="px-4 pb-4">
        {error ? (
          <div className="mb-3 flex items-start gap-2 rounded-lg border border-destructive/30 bg-destructive/5 px-3 py-2 text-[11px] text-destructive">
            <AlertCircleIcon className="mt-0.5 size-3.5 shrink-0" />
            <div className="min-w-0 flex-1">
              <div className="font-semibold">{STE.loadFail}</div>
              <div className="mt-0.5 text-[10px]">{error}</div>
            </div>
            <Button size="sm" variant="ghost" className="h-6 px-2 text-[10px]" onClick={() => void load(true)}>
              {STE.retry}
            </Button>
          </div>
        ) : null}
        {renderDashboard()}
      </CardContent>
    </Card>
  );
}
