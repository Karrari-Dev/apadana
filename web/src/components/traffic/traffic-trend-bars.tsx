"use client";

import { useMemo, useState } from "react";
import { TrendingUp } from "lucide-react";
import { EmptyState } from "@/components/enterprise/empty-state";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useDisplayTime } from "@/components/providers/display-time-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { formatUtcBucketLabel, formatUtcBucketShort, type DisplayTimePrefs } from "@/lib/display-time";
import { cn, formatBytes } from "@/lib/utils";
import type { TrafficPeriodPoint } from "@/types/api";

type TrendRange = "daily" | "weekly" | "monthly";

interface TrafficTrendBarsProps {
  data: TrafficPeriodPoint[];
  range: TrendRange;
  className?: string;
}

function formatPeriodLabel(isoDate: string, range: TrendRange, prefs: DisplayTimePrefs): string {
  return formatUtcBucketLabel(isoDate, range, prefs);
}

function formatPeriodShort(isoDate: string, range: TrendRange, prefs: DisplayTimePrefs): string {
  return formatUtcBucketShort(isoDate, range, prefs);
}

export function TrafficTrendBars({ data, range, className }: TrafficTrendBarsProps) {
  const [activeIndex, setActiveIndex] = useState<number | null>(null);
  const prefs = useDisplayTime();
  const { t } = useI18n();

  const points = useMemo(
    () =>
      data.map((point, index) => ({
        index,
        label: formatPeriodLabel(point.period_start, range, prefs),
        shortLabel: formatPeriodShort(point.period_start, range, prefs),
        total: point.bytes_total,
        down: point.bytes_down,
        up: point.bytes_up,
      })),
    [data, prefs, range],
  );

  const peak = Math.max(...points.map((p) => p.total), 1);
  const periodTotal = points.reduce((sum, p) => sum + p.total, 0);
  const active = activeIndex != null ? points[activeIndex] : points[points.length - 1];

  if (points.length === 0) {
    return (
      <EmptyState
        icon={TrendingUp}
        title={t("traffic.noTrendTitle")}
        description={t("traffic.noTrendDesc")}
        className="py-12"
      />
    );
  }

  return (
    <div className={cn("space-y-4", className)}>
      <div className="flex flex-wrap items-end justify-between gap-3 rounded-lg surface-sunken px-4 py-3">
        <div>
          <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
            {active?.label ?? t("traffic.selectedPeriod")}
          </p>
          <p className="mt-0.5 text-2xl font-semibold tabular-nums tracking-tight">
            {formatBytes(active?.total ?? 0)}
          </p>
        </div>
        <div className="text-end text-xs text-muted-foreground">
          <p>
            {t("traffic.periodTotal")}:{" "}
            <span className="font-medium text-foreground">{formatBytes(periodTotal)}</span>
          </p>
          {active && (
            <p className="mt-0.5">
              ↓ {formatBytes(active.down)} · ↑ {formatBytes(active.up)}
            </p>
          )}
        </div>
      </div>

      <div
        className="flex items-end gap-2 sm:gap-3"
        dir="ltr"
        role="list"
        aria-label={t("traffic.trendAria")}
      >
        {points.map((point) => {
          const share = point.total > 0 ? Math.max(8, (point.total / peak) * 100) : 0;
          const downShare = point.total > 0 ? (point.down / point.total) * 100 : 0;
          const upShare = point.total > 0 ? (point.up / point.total) * 100 : 0;
          const isActive = activeIndex === point.index;

          return (
            <Tooltip key={point.index}>
              <TooltipTrigger asChild>
                <div
                  role="listitem"
                  tabIndex={0}
                  className="flex min-w-0 flex-1 flex-col items-center gap-2"
                  onMouseEnter={() => setActiveIndex(point.index)}
                  onMouseLeave={() => setActiveIndex(null)}
                  onFocus={() => setActiveIndex(point.index)}
                  onBlur={() => setActiveIndex(null)}
                >
                  <div className="relative h-40 w-full border-b border-border/80">
                    <div
                      className={cn(
                        "absolute inset-x-0 bottom-0 mx-auto w-full max-w-[3.25rem] overflow-hidden rounded-t-md transition-all duration-300",
                        point.total > 0 ? "" : "bg-border/80",
                        isActive && "ring-2 ring-accent/40 ring-offset-2 ring-offset-card",
                      )}
                      style={{ height: point.total > 0 ? `${share}%` : "6px" }}
                    >
                      {point.total > 0 ? (
                        <>
                          <div className="w-full bg-accent/45" style={{ height: `${upShare}%` }} />
                          <div className="w-full bg-gradient-to-t from-accent/50 to-accent" style={{ height: `${downShare}%` }} />
                        </>
                      ) : null}
                    </div>
                  </div>
                  <span
                    className={cn(
                      "max-w-full truncate text-[10px] font-medium sm:text-xs",
                      isActive ? "text-foreground" : "text-muted-foreground",
                    )}
                  >
                    {point.shortLabel}
                  </span>
                </div>
              </TooltipTrigger>
              <TooltipContent side="top" className="text-xs">
                <p className="font-medium">{point.label}</p>
                <p>{t("traffic.tooltipTotal", { bytes: formatBytes(point.total) })}</p>
                <p className="text-muted-foreground">
                  ↓ {formatBytes(point.down)} · ↑ {formatBytes(point.up)}
                </p>
              </TooltipContent>
            </Tooltip>
          );
        })}
      </div>
    </div>
  );
}
