"use client";

import { ArrowDownIcon, ArrowUpIcon } from "lucide-react";
import { Area, AreaChart, CartesianGrid, XAxis, YAxis } from "recharts";

import { type ChartConfig, ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart";
import { intlLocale, t } from "@/i18n";
import { formatBytes } from "@/lib/format";
import type { VPNStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

import { formatRate } from "./_state/vpn";

const windowMs = 10 * 60 * 1000;
const tickMs = 2 * 60 * 1000;

// Text colors of the theme: the chart ramp is too pale on some surfaces. The
// dashed line tells the upload apart without color.
const config = {
  rx_bps: { label: t("Download rate"), color: "var(--primary)" },
  tx_bps: { label: t("Upload rate"), color: "var(--muted-foreground)" },
} satisfies ChartConfig;

const clock = (ms: number, second?: "2-digit") =>
  new Date(ms).toLocaleTimeString(intlLocale, { hour: "2-digit", minute: "2-digit", second });

/** Traffic of the last 10 minutes. The current speed and the totals are text, and only shown while connected. */
export function VPNGraph({ status }: { status: VPNStatus }) {
  const last = status.samples.at(-1);
  if (!last) return null;
  // Later the samples can stop, and the server counts no totals.
  const connected = status.state === "connected";
  const start = last.t - windowMs;
  const firstTick = Math.ceil(start / tickMs) * tickMs;
  const ticks = [0, 1, 2, 3, 4].map((i) => firstTick + i * tickMs);
  const figures = [
    { key: "rx_bps", icon: ArrowDownIcon, rate: last.rx_bps, total: status.rx_bytes },
    { key: "tx_bps", icon: ArrowUpIcon, rate: last.tx_bps, total: status.tx_bytes },
  ] as const;

  return (
    <div className="flex flex-col gap-2">
      <dl className="flex flex-wrap gap-x-6 gap-y-1 text-sm">
        {figures.map(({ key, icon: Icon, rate, total }) => (
          <div key={key} className="flex items-center gap-1.5">
            <dt className="flex items-center gap-1 text-muted-foreground">
              <span
                aria-hidden
                className={cn(
                  "me-0.5 w-4 border-t-2",
                  key === "rx_bps" ? "border-primary" : "border-muted-foreground border-dashed",
                )}
              />
              <Icon aria-hidden className="size-3.5" />
              {config[key].label}
            </dt>
            <dd className="tabular-nums">
              {connected ? formatRate(rate) : "–"}
              {connected && (
                <span className="text-muted-foreground"> · {t("{size} in total", { size: formatBytes(total) })}</span>
              )}
            </dd>
          </div>
        ))}
      </dl>
      <ChartContainer
        config={config}
        className="aspect-auto h-40 w-full"
        role="img"
        aria-label={
          connected
            ? t("Traffic through the VPN in the last 10 minutes. Now: download {down}, upload {up}.", {
                down: formatRate(last.rx_bps),
                up: formatRate(last.tx_bps),
              })
            : t("Traffic through the VPN in the last 10 minutes.")
        }
      >
        <AreaChart
          data={status.samples}
          margin={{ top: 8, right: 8, bottom: 0, left: 0 }}
          // The figures above say the same, and the chart changes every second.
          accessibilityLayer={false}
        >
          <CartesianGrid vertical={false} />
          <XAxis
            dataKey="t"
            type="number"
            domain={[start, last.t]}
            allowDataOverflow
            ticks={ticks}
            tickFormatter={(ms: number) => clock(ms)}
            tickLine={false}
            axisLine={false}
            tick={{ fontSize: 10 }}
            tickMargin={6}
          />
          <YAxis
            domain={[0, "auto"]}
            // A no-break space keeps the unit on the line of its number.
            tickFormatter={(bps: number) => formatRate(bps).replace(" ", "\u00a0")}
            tickLine={false}
            axisLine={false}
            tick={{ fontSize: 10 }}
            tickCount={4}
            width={72}
          />
          <ChartTooltip
            isAnimationActive={false}
            content={
              <ChartTooltipContent
                labelFormatter={(_, payload) => clock(Number(payload[0]?.payload?.t), "2-digit")}
                formatter={(value, name) => (
                  <div className="flex w-full items-center justify-between gap-4">
                    <span>{config[name as keyof typeof config].label}</span>
                    <span className="font-medium font-mono tabular-nums">{formatRate(Number(value))}</span>
                  </div>
                )}
              />
            }
          />
          <Area
            dataKey="rx_bps"
            stroke="var(--color-rx_bps)"
            strokeWidth={2}
            fill="var(--color-rx_bps)"
            fillOpacity={0.12}
            isAnimationActive={false}
          />
          <Area
            dataKey="tx_bps"
            stroke="var(--color-tx_bps)"
            strokeWidth={2}
            strokeDasharray="4 3"
            fill="none"
            isAnimationActive={false}
          />
        </AreaChart>
      </ChartContainer>
    </div>
  );
}
