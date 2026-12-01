"use client";

import * as React from "react";

import {
  ActivityIcon,
  AlertCircleIcon,
  BadgeDollarSignIcon,
  BugIcon,
  CheckCircle2Icon,
  FileTextIcon,
  Globe2Icon,
  LayersIcon,
  type LucideIcon,
  RefreshCwIcon,
  ScanSearchIcon,
  SendIcon,
  ShieldCheckIcon,
  TargetIcon,
} from "lucide-react";
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { type ChartConfig, ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart";
import { Progress } from "@/components/ui/progress";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  api,
  type BugBountyDashboardActivity,
  type BugBountyDashboardBucket,
  type BugBountyDashboardData,
  type BugBountyDashboardModule,
} from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";

const BB = {
  title: "BUG BOUNTY STATUS",
  subtitle: "Show HackerOne and Google VRP test modules in one workspace.",
  format: "H1 + GVRP",
  formatHint: "Program models",
  live: "LIVE 10 S",
  refresh: "Refresh data",
  lastData: "LAST DATA",
  loadFail: "LOAD FAIL. Check API. Retry.",
  retry: "Retry",
  loading: "LOAD DATA...",
  noData: "NO BOUNTY RECORD.",
  all: "ALL",
  programs: "PROGRAM MODELS",
  scope: "SCOPE ASSETS",
  reports: "REPORTS",
  triage: "TRIAGED",
  awarded: "AWARDED",
  bountyTotal: "BOUNTY TOTAL",
  activeModules: "MODULES ACTIVE",
  records: "RECORDS",
  confirmed: "CONFIRMED",
  distinct: "DISTINCT OBJECTS",
  highConfidence: "HIGH CONF.",
  byDay: "RECORDS BY DAY",
  byStatus: "RECORDS BY STATUS",
  bySource: "RECORDS BY SOURCE",
  bySeverity: "RECORDS BY SEVERITY",
  bySegment: "RECORDS BY SEGMENT",
  recent: "RECENT BOUNTY RECORDS",
  summary: "STE SUMMARY",
  programsTab: "Programs",
  scopeTab: "Scope",
  reportsTab: "Reports",
  triageTab: "Triage",
  bountiesTab: "Bounties",
  disclosureTab: "Disclosure",
  hackerOneTab: "HackerOne",
  googleVrpTab: "Google VRP",
  programKey: "PROGRAM",
  platform: "PLATFORM",
  model: "MODEL",
  safeHarbor: "SAFE HARBOR",
  disclosurePolicy: "DISCLOSURE",
  rewardRange: "RANGE",
  asset: "ASSET",
  assetType: "TYPE",
  maxSeverity: "MAX SEVERITY",
  rewardTiers: "GOOGLE VRP REWARD TIERS",
  rewardCode: "CODE",
  rewardAmount: "AMOUNT RANGE",
  infoTier: "INFO TIER",
  action: "ACTION",
  module: "MODULE",
  object: "OBJECT",
  status: "STATUS",
  source: "SOURCE",
  time: "TIME",
  noteScope:
    "HackerOne scope sets asset eligibility, bounty eligibility and environmental score. Google VRP scope uses owned services and account limits.",
} as const;

const MODULE_TABS = [
  { value: "overview", label: BB.all, icon: LayersIcon },
  { value: "programs", label: BB.programsTab, icon: ShieldCheckIcon },
  { value: "scope", label: BB.scopeTab, icon: TargetIcon },
  { value: "reports", label: BB.reportsTab, icon: FileTextIcon },
  { value: "triage", label: BB.triageTab, icon: ScanSearchIcon },
  { value: "bounties", label: BB.bountiesTab, icon: BadgeDollarSignIcon },
  { value: "disclosure", label: BB.disclosureTab, icon: SendIcon },
  { value: "hackerone", label: BB.hackerOneTab, icon: BugIcon },
  { value: "google-vrp", label: BB.googleVrpTab, icon: Globe2Icon },
] as const;

const chartConfig = {
  count: { label: BB.records, color: "hsl(217 91% 60%)" },
} satisfies ChartConfig;

const numberFormat = new Intl.NumberFormat("en-US");
const moneyFormat = new Intl.NumberFormat("en-US", {
  style: "currency",
  currency: "USD",
  maximumFractionDigits: 0,
});

function formatTime(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "-" : date.toLocaleTimeString();
}

function percentage(value: number, total: number): number {
  return total > 0 ? Math.min(100, Math.round((value / total) * 100)) : 0;
}

function Metric({ label, value, icon: Icon }: { label: string; value: string | number; icon: LucideIcon }) {
  return (
    <div className="rounded-lg border bg-muted/30 p-3">
      <div className="flex items-center gap-2 font-medium text-[11px] text-muted-foreground uppercase tracking-wide">
        <Icon className="h-3.5 w-3.5" />
        {label}
      </div>
      <div className="mt-1 font-semibold text-xl tabular-nums">{value}</div>
    </div>
  );
}

function DailyChart({ data }: { data: BugBountyDashboardBucket[] }) {
  if (data.length === 0) {
    return <div className="py-6 text-center text-muted-foreground text-xs">{BB.noData}</div>;
  }
  return (
    <ChartContainer config={chartConfig} className="h-52 w-full">
      <BarChart data={data} margin={{ left: 8, right: 8 }}>
        <CartesianGrid vertical={false} />
        <XAxis dataKey="label" tickLine={false} axisLine={false} fontSize={10} />
        <YAxis allowDecimals={false} tickLine={false} axisLine={false} width={28} />
        <ChartTooltip content={<ChartTooltipContent />} />
        <Bar dataKey="count" fill="var(--color-count)" radius={4} />
      </BarChart>
    </ChartContainer>
  );
}

function BucketPanel({ title, buckets, total }: { title: string; buckets: BugBountyDashboardBucket[]; total: number }) {
  return (
    <div className="space-y-2">
      <div className="font-medium text-[11px] text-muted-foreground uppercase tracking-wide">{title}</div>
      {buckets.length === 0 ? (
        <div className="text-muted-foreground text-xs">{BB.noData}</div>
      ) : (
        buckets.slice(0, 6).map((bucket) => (
          <div key={bucket.label} className="space-y-1">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="truncate">{bucket.label}</span>
              <span className="text-muted-foreground tabular-nums">{numberFormat.format(bucket.count)}</span>
            </div>
            <Progress value={percentage(bucket.count, total)} className="h-1.5" />
          </div>
        ))
      )}
    </div>
  );
}

function ActivityList({ activity }: { activity: BugBountyDashboardActivity[] }) {
  if (activity.length === 0) {
    return <div className="py-4 text-center text-muted-foreground text-xs">{BB.noData}</div>;
  }
  return (
    <div className="space-y-2">
      {activity.map((item) => (
        <div
          key={`${item.module}-${item.object_id}-${item.created_at}-${item.status}-${item.source}`}
          className="flex items-center justify-between gap-3 rounded-md border bg-muted/20 px-3 py-2 text-xs"
        >
          <div className="min-w-0">
            <div className="truncate font-medium">
              <Badge variant="outline" className="mr-2 text-[10px]">
                {item.module}
              </Badge>
              {item.object || item.object_id}
            </div>
            <div className="mt-0.5 truncate text-muted-foreground">
              {item.status} · {item.source}
            </div>
          </div>
          <span className="shrink-0 text-muted-foreground tabular-nums">{formatTime(item.created_at)}</span>
        </div>
      ))}
    </div>
  );
}

function ModuleDashboard({
  module,
  activity,
}: {
  module: BugBountyDashboardModule;
  activity: BugBountyDashboardActivity[];
}) {
  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <Metric label={BB.records} value={numberFormat.format(module.records)} icon={FileTextIcon} />
        <Metric label={BB.distinct} value={numberFormat.format(module.distinct_objects)} icon={TargetIcon} />
        <Metric label={BB.confirmed} value={numberFormat.format(module.confirmed)} icon={CheckCircle2Icon} />
        <Metric label={BB.highConfidence} value={numberFormat.format(module.high_confidence)} icon={ActivityIcon} />
        <Metric label={BB.bountyTotal} value={moneyFormat.format(module.bounty_total)} icon={BadgeDollarSignIcon} />
      </div>
      <div className="text-muted-foreground text-xs">
        {BB.summary}: {module.label} · {module.segments.length > 0 ? module.segments[0].label : BB.noData} ·{" "}
        {module.last_activity_at ? formatTime(module.last_activity_at) : "-"}
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <DailyChart data={module.daily} />
        <div className="grid gap-4 sm:grid-cols-2">
          <BucketPanel title={BB.byStatus} buckets={module.statuses} total={module.records} />
          <BucketPanel title={BB.bySeverity} buckets={module.severities} total={module.records} />
          <BucketPanel title={BB.bySource} buckets={module.sources} total={module.records} />
          <BucketPanel title={BB.bySegment} buckets={module.segments} total={module.records} />
        </div>
      </div>
      <div className="space-y-2">
        <div className="font-medium text-[11px] text-muted-foreground uppercase tracking-wide">{BB.recent}</div>
        <ActivityList activity={activity.slice(0, 8)} />
      </div>
    </div>
  );
}

function ProgramsTab({ data }: { data: BugBountyDashboardData }) {
  return (
    <div className="space-y-3">
      {data.programs.map((program) => (
        <div key={program.key} className="rounded-lg border bg-muted/20 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-medium">{program.name}</div>
            <Badge variant={program.status === "active" ? "default" : "secondary"}>{program.platform}</Badge>
          </div>
          <div className="mt-2 grid gap-2 text-muted-foreground text-xs sm:grid-cols-2 lg:grid-cols-4">
            <div>
              {BB.model}: {program.model}
            </div>
            <div>
              {BB.safeHarbor}: {program.safe_harbor}
            </div>
            <div>
              {BB.disclosurePolicy}: {program.disclosure_policy}
            </div>
            <div>
              {BB.rewardRange}: {moneyFormat.format(program.min_bounty)} - {moneyFormat.format(program.max_bounty)}
            </div>
          </div>
        </div>
      ))}
    </div>
  );
}

function ScopeTab({ data }: { data: BugBountyDashboardData }) {
  return (
    <div className="space-y-2">
      {data.assets.map((asset) => (
        <div
          key={`${asset.program_key}-${asset.asset}-${asset.task_id}`}
          className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/20 px-3 py-2 text-xs"
        >
          <div className="min-w-0">
            <div className="truncate font-medium">{asset.asset}</div>
            <div className="truncate text-muted-foreground">
              {asset.program_key} · {asset.source}
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Badge variant="outline">{asset.asset_type}</Badge>
            <Badge variant={asset.status === "in_scope" ? "default" : "secondary"}>{asset.status}</Badge>
            <span className="text-muted-foreground tabular-nums">{asset.max_severity}</span>
          </div>
        </div>
      ))}
    </div>
  );
}

function RewardsTable({ data }: { data: BugBountyDashboardData }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-xs">
        <thead className="text-left text-muted-foreground">
          <tr>
            <th className="py-2 pr-3 font-medium">{BB.rewardCode}</th>
            <th className="py-2 pr-3 font-medium">{BB.rewardTiers}</th>
            <th className="py-2 pr-3 font-medium">{BB.infoTier}</th>
            <th className="py-2 pr-3 font-medium">{BB.action}</th>
            <th className="py-2 pr-3 font-medium">{BB.rewardAmount}</th>
          </tr>
        </thead>
        <tbody>
          {data.rewards.map((reward) => (
            <tr key={reward.code} className="border-t">
              <td className="py-2 pr-3 font-medium">{reward.code}</td>
              <td className="py-2 pr-3">{reward.label}</td>
              <td className="py-2 pr-3">{reward.information_tier || "-"}</td>
              <td className="py-2 pr-3">{reward.action_criticality || "-"}</td>
              <td className="py-2 pr-3 tabular-nums">
                {moneyFormat.format(reward.min_amount)} - {moneyFormat.format(reward.max_amount)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function OverviewDashboard({ data }: { data: BugBountyDashboardData }) {
  const daily = data.modules
    .flatMap((module) => module.daily)
    .reduce<Record<string, number>>((acc, bucket) => {
      acc[bucket.label] = (acc[bucket.label] ?? 0) + bucket.count;
      return acc;
    }, {});
  const dailyBuckets = Object.entries(daily)
    .map(([label, count]) => ({ label, count }))
    .sort((a, b) => a.label.localeCompare(b.label))
    .slice(-14);
  const statuses = data.modules
    .flatMap((module) => module.statuses)
    .reduce<Record<string, number>>((acc, bucket) => {
      acc[bucket.label] = (acc[bucket.label] ?? 0) + bucket.count;
      return acc;
    }, {});
  const statusBuckets = Object.entries(statuses)
    .map(([label, count]) => ({ label, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 10);
  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Metric label={BB.programs} value={numberFormat.format(data.total_programs)} icon={ShieldCheckIcon} />
        <Metric label={BB.scope} value={numberFormat.format(data.total_assets)} icon={TargetIcon} />
        <Metric label={BB.reports} value={numberFormat.format(data.total_reports)} icon={FileTextIcon} />
        <Metric label={BB.bountyTotal} value={moneyFormat.format(data.bounty_total)} icon={BadgeDollarSignIcon} />
      </div>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Metric label={BB.triage} value={numberFormat.format(data.triaged_reports)} icon={ScanSearchIcon} />
        <Metric label={BB.awarded} value={numberFormat.format(data.awarded_reports)} icon={CheckCircle2Icon} />
        <Metric label={BB.activeModules} value={numberFormat.format(data.active_modules)} icon={LayersIcon} />
        <Metric
          label={BB.highConfidence}
          value={numberFormat.format(data.modules.reduce((sum, module) => sum + module.high_confidence, 0))}
          icon={ActivityIcon}
        />
      </div>
      <div className="text-muted-foreground text-xs">
        {BB.summary}: {BB.noteScope}
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <div className="space-y-2">
          <div className="font-medium text-[11px] text-muted-foreground uppercase tracking-wide">{BB.byDay}</div>
          <DailyChart data={dailyBuckets} />
        </div>
        <BucketPanel title={BB.byStatus} buckets={statusBuckets} total={data.total_reports + data.total_assets} />
      </div>
      <div className="space-y-2">
        <div className="font-medium text-[11px] text-muted-foreground uppercase tracking-wide">{BB.rewardTiers}</div>
        <RewardsTable data={data} />
      </div>
      <div className="space-y-2">
        <div className="font-medium text-[11px] text-muted-foreground uppercase tracking-wide">{BB.recent}</div>
        <ActivityList activity={data.recent_activity} />
      </div>
    </div>
  );
}

export function BugBountyDashboardPanel() {
  const [data, setData] = React.useState<BugBountyDashboardData | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [updatedAt, setUpdatedAt] = React.useState<string | null>(null);

  const load = React.useCallback(async () => {
    try {
      const next = await api.bugBountyDashboard();
      setData(next);
      setUpdatedAt(new Date().toLocaleTimeString());
      setError(null);
    } catch {
      setError(BB.loadFail);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
    return setVisibleInterval(() => {
      void load();
    }, 10000);
  }, [load]);

  const moduleFor = (key: string) => data?.modules.find((module) => module.key === key);
  const activityFor = (key: string) => data?.recent_activity.filter((item) => item.module === key) ?? [];

  let panel = null;
  if (loading && !data) {
    panel = <div className="py-8 text-center text-muted-foreground text-xs">{BB.loading}</div>;
  } else if (data) {
    panel = (
      <Tabs defaultValue="overview" className="flex min-h-0 flex-1 flex-col">
        <TabsList variant="line" className="flex h-auto w-full shrink-0 justify-start gap-1 overflow-x-auto border-b">
          {MODULE_TABS.map((tab) => {
            const module = moduleFor(tab.value);
            const count = tab.value === "overview" ? data.total_reports : (module?.records ?? 0);
            return (
              <TabsTrigger key={tab.value} value={tab.value} className="gap-1 whitespace-nowrap text-[11px]">
                <tab.icon className="h-3 w-3" />
                {tab.label}
                <Badge variant="secondary" className="ml-1 px-1.5 py-0 text-[10px]">
                  {count > 99 ? "99+" : count}
                </Badge>
              </TabsTrigger>
            );
          })}
        </TabsList>
        <TabsContent value="overview" className="mt-0 min-h-0 flex-1 overflow-y-auto pr-1">
          <OverviewDashboard data={data} />
        </TabsContent>
        <TabsContent value="programs" className="mt-0 min-h-0 flex-1 overflow-y-auto pr-1">
          <ProgramsTab data={data} />
        </TabsContent>
        <TabsContent value="scope" className="mt-0 min-h-0 flex-1 overflow-y-auto pr-1">
          <ScopeTab data={data} />
        </TabsContent>
        {MODULE_TABS.filter((tab) => !["overview", "programs", "scope"].includes(tab.value)).map((tab) => {
          const module = moduleFor(tab.value);
          return (
            <TabsContent key={tab.value} value={tab.value} className="mt-0 min-h-0 flex-1 overflow-y-auto pr-1">
              {module ? (
                <ModuleDashboard module={module} activity={activityFor(tab.value)} />
              ) : (
                <div className="py-8 text-center text-muted-foreground text-xs">{BB.noData}</div>
              )}
            </TabsContent>
          );
        })}
      </Tabs>
    );
  }

  return (
    <Card id="bug-bounty-status" className="flex h-full min-h-0 scroll-mt-20 flex-col">
      <CardHeader className="flex shrink-0 flex-row items-center justify-between gap-3 pt-3 pb-2">
        <div>
          <div className="flex items-center gap-2">
            <BugIcon className="h-4 w-4 text-primary" />
            <h2 className="font-semibold text-base">{BB.title}</h2>
            <Badge variant="outline">{BB.format}</Badge>
          </div>
          <p className="mt-1 text-muted-foreground text-xs">{BB.subtitle}</p>
        </div>
        <div className="flex items-center gap-2 text-[11px] text-muted-foreground">
          <span className="inline-flex items-center gap-1 rounded-full border bg-emerald-500/10 px-2 py-1 text-emerald-600">
            <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
            {BB.live}
          </span>
          {updatedAt ? (
            <span>
              {BB.lastData}: {updatedAt}
            </span>
          ) : null}
          <Button variant="ghost" size="icon" onClick={() => void load()} aria-label={BB.refresh}>
            <RefreshCwIcon className="h-3.5 w-3.5" />
          </Button>
        </div>
      </CardHeader>
      <CardContent className="flex min-h-0 flex-1 flex-col overflow-hidden">
        {error ? (
          <div className="mb-3 flex items-center justify-between gap-3 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-destructive text-xs">
            <span className="flex items-center gap-2">
              <AlertCircleIcon className="h-3.5 w-3.5" />
              {error}
            </span>
            <Button variant="outline" size="sm" onClick={() => void load()}>
              {BB.retry}
            </Button>
          </div>
        ) : null}
        {panel}
      </CardContent>
    </Card>
  );
}
