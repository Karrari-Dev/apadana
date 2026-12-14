"use client";

import { useSearchParams } from "next/navigation";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  ArrowDownToLine,
  ArrowUpFromLine,
  HardDrive,
  RefreshCw,
  Server,
  UserRound,
} from "lucide-react";
import { toast } from "sonner";
import { ApiError } from "@/lib/api/client";
import { Button } from "@/components/ui/button";
import { ErrorState } from "@/components/enterprise/error-state";
import { PageHeader } from "@/components/enterprise/page-header";
import { RealtimeIndicator } from "@/components/enterprise/realtime-indicator";
import { StatCard } from "@/components/enterprise/stat-card";
import { TrafficProtocolPanel } from "@/components/traffic/traffic-protocol-panel";
import { TrafficRankBoard } from "@/components/traffic/traffic-rank-board";
import { TrafficTrendBars } from "@/components/traffic/traffic-trend-bars";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useRealtime } from "@/hooks/use-realtime";
import { trafficApi } from "@/lib/api/endpoints";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { useResellerScope } from "@/hooks/use-reseller-scope";
import { isResellerProtocolAllowed } from "@/lib/reseller-scope";
import { actorCacheKey, currentActorCacheKey } from "@/lib/auth/query-cache";
import { CHART_REFRESH_MS, invalidateOnRealtimeEvent, isPassiveRealtimeReason } from "@/lib/realtime-config";
import { formatBytes } from "@/lib/utils";

type Range = "daily" | "weekly" | "monthly";

export default function TrafficPageContent() {
  const { t } = useI18n();
  const RANGE_HINT: Record<Range, string> = {
    daily: t("traffic.last7Days"),
    weekly: t("traffic.last4Weeks"),
    monthly: t("traffic.last6Months"),
  };
  const selectedRange = useSearchParams().get("range");
  const range: Range = selectedRange === "weekly" || selectedRange === "monthly" ? selectedRange : "daily";
  const setRange = (value: string) => {
    if (value !== "daily" && value !== "weekly" && value !== "monthly") return;
    const { pathname, search, hash } = window.location;
    const params = new URLSearchParams(search);
    if (value === "daily") params.delete("range");
    else params.set("range", value);
    const next = params.toString();
    window.history.replaceState(null, "", pathname + (next ? `?${next}` : "") + hash);
  };
  const queryClient = useQueryClient();
  const session = useAdminSession();
  const isReseller = session?.role === "reseller";
  const { allowedProtocols } = useResellerScope();
  const actor = session ? actorCacheKey(session) : currentActorCacheKey();

  const analyticsQuery = useQuery({
    queryKey: ["traffic", "analytics", range, actor],
    queryFn: () => trafficApi.analytics(range),
    staleTime: CHART_REFRESH_MS,
    refetchOnMount: true,
    refetchInterval: CHART_REFRESH_MS,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: false,
  });

  const { status } = useRealtime("traffic", (reason) => {
    if (isPassiveRealtimeReason(reason)) return;
    invalidateOnRealtimeEvent(queryClient, ["traffic"], reason);
  });

  const analytics = analyticsQuery.data;
  const summary = analytics?.summary;
  const periodTotals = isReseller ? undefined : analytics?.period_totals;
  const historySeries = isReseller ? undefined : analytics?.panel_history_series;
  const unattributed = (analytics?.unattributed_rx_bytes ?? 0) + (analytics?.unattributed_tx_bytes ?? 0);
  const initialLoading = analyticsQuery.isLoading && !analytics;

  async function refresh() {
    const result = await analyticsQuery.refetch();
    if (result.isError) {
      toast.error(result.error instanceof ApiError ? result.error.message : t("traffic.toasts.refreshError"));
      return;
    }
    toast.success(t("traffic.toasts.refreshSuccess"));
  }

  return (
    <div className="page-stack space-y-6">
      <PageHeader
        title={t("traffic.title")}
        description={isReseller ? t("traffic.descriptionReseller") : t("traffic.descriptionAdmin")}
        actions={
          <>
            <RealtimeIndicator status={status} />
            <Button variant="outline" size="sm" onClick={() => void refresh()} disabled={initialLoading}>
              <RefreshCw className="h-4 w-4" />
              {t("common.refresh")}
            </Button>
          </>
        }
      />


      {analyticsQuery.isError ? <ErrorState onRetry={() => analyticsQuery.refetch()} /> : (
        <>
        <div className="grid min-w-0 gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <StatCard
            title={t(periodTotals ? "traffic.currentAccounted" : "traffic.totalAccounted")}
            value={summary ? formatBytes(summary.total_bytes) : "—"}
            icon={HardDrive}
            loading={initialLoading}
            subtitle={
              summary
                ? `↓ ${formatBytes(summary.total_rx_bytes)} · ↑ ${formatBytes(summary.total_tx_bytes)}`
                : undefined
            }
          />
          <StatCard
            title={t("traffic.today")}
            value={summary ? formatBytes(summary.traffic_today) : "—"}
            icon={ArrowDownToLine}
            loading={initialLoading}
            subtitle={t("traffic.utcDayDelta")}
          />
          <StatCard
            title={t("traffic.thisMonth")}
            value={summary ? formatBytes(summary.traffic_month) : "—"}
            icon={ArrowUpFromLine}
            loading={initialLoading}
            subtitle={t("traffic.monthToDate")}
          />
          <StatCard
            title={t("traffic.liveSessions")}
            value={summary?.total_active_sessions ?? "—"}
            icon={Activity}
            loading={initialLoading}
            subtitle={
              summary
                ? t("traffic.liveSessionBytes", { bytes: formatBytes(summary.live_session_bytes) })
                : undefined
            }
          />
        </div>

      <Card className="enterprise-card accent-border-top">
        <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-4 pb-4">
          <div>
            <CardTitle>{t("traffic.usageTrend")}</CardTitle>
            <CardDescription>
              {RANGE_HINT[range]} · {t(historySeries ? "traffic.anonymousHistory" : "traffic.currentAccountScope")}
            </CardDescription>
          </div>
          <Tabs value={range} onValueChange={setRange} className="min-w-0">
            <TabsList aria-label={t("traffic.periodAria")} className="w-full sm:w-auto">
              <TabsTrigger value="daily">{t("traffic.range7d")}</TabsTrigger>
              <TabsTrigger value="weekly">{t("traffic.range4w")}</TabsTrigger>
              <TabsTrigger value="monthly">{t("traffic.range6m")}</TabsTrigger>
            </TabsList>
          </Tabs>
        </CardHeader>
        <CardContent>
          {initialLoading ? (
            <Skeleton className="h-64 w-full" />
          ) : (
            <div className="space-y-4">
              {periodTotals ? (
                <dl className="grid gap-3 sm:grid-cols-2">
                  {([
                    ["traffic.panelHistoryPeriod", periodTotals.panel_history],
                    ["traffic.currentAccountsPeriod", periodTotals.current_accounts],
                  ] as const).map(([label, total]) => (
                    <div className="rounded-lg surface-sunken px-4 py-3" key={label}>
                      <dt className="text-sm text-muted-foreground">{t(label)}</dt>
                      <dd className="font-semibold tabular-nums">{formatBytes(total.bytes_total)}</dd>
                      <dd className="text-xs text-muted-foreground">
                        ↓ {formatBytes(total.bytes_down)} · ↑ {formatBytes(total.bytes_up)}
                      </dd>
                    </div>
                  ))}
                </dl>
              ) : null}
              <TrafficTrendBars data={historySeries ?? analytics?.series ?? []} range={range} />
            </div>
          )}
        </CardContent>
      </Card>

      <div className="grid min-w-0 gap-4 xl:grid-cols-2">
        <Card className="enterprise-card h-full">
          <CardHeader className="pb-3">
            <div className="flex items-center gap-2">
              <UserRound className="h-4 w-4 text-accent-text" aria-hidden />
              <div>
                <CardTitle className="text-base">{t("traffic.topUsers")}</CardTitle>
                <CardDescription>{t("traffic.lifetimeUsage")}</CardDescription>
              </div>
            </div>
          </CardHeader>
          <CardContent>
            {initialLoading ? (
              <Skeleton className="h-48 w-full" />
            ) : (
              <TrafficRankBoard items={analytics?.top_users ?? []} kind="user" />
            )}
          </CardContent>
        </Card>

        <Card className="enterprise-card h-full">
          <CardHeader className="pb-3">
            <div className="flex items-center gap-2">
              <Server className="h-4 w-4 text-accent-text" aria-hidden />
              <div>
                <CardTitle className="text-base">{t("traffic.topNodes")}</CardTitle>
                <CardDescription>{t("traffic.lifetimePerNode")}</CardDescription>
              </div>
            </div>
          </CardHeader>
          <CardContent>
            {initialLoading ? (
              <Skeleton className="h-48 w-full" />
            ) : (
              <TrafficRankBoard
                items={analytics?.top_nodes ?? []}
                kind="node"
                emptyTitle={t("traffic.noEdgeNodesTitle")}
                emptyDescription={t("traffic.noEdgeNodesDesc")}
              />
            )}
          </CardContent>
        </Card>
      </div>

      <Card className="enterprise-card">
        <CardHeader className="pb-3">
          <CardTitle className="text-base">{t("traffic.byProtocol")}</CardTitle>
          <CardDescription>{t("traffic.byProtocolDesc")}</CardDescription>
        </CardHeader>
        <CardContent>
          {initialLoading ? (
            <Skeleton className="h-40 w-full" />
          ) : (
            <>
              <TrafficProtocolPanel
                items={(analytics?.by_protocol ?? []).filter((item) =>
                  isResellerProtocolAllowed(allowedProtocols, item.protocol),
                )}
              />
              {unattributed > 0 ? <p className="mt-3 text-xs text-muted-foreground">{t("traffic.unattributed", { bytes: formatBytes(unattributed) })}</p> : null}
            </>
          )}
        </CardContent>
      </Card>
        </>
      )}
    </div>
  );
}
