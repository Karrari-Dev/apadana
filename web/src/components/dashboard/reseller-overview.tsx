"use client";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, Users } from "lucide-react";
import { ErrorState } from "@/components/enterprise/error-state";
import { PageHeader } from "@/components/enterprise/page-header";
import { RealtimeIndicator } from "@/components/enterprise/realtime-indicator";
import { StatCard } from "@/components/enterprise/stat-card";
import { TrafficProtocolPanel } from "@/components/traffic/traffic-protocol-panel";
import { TrafficTrendBars } from "@/components/traffic/traffic-trend-bars";
import { Skeleton } from "@/components/ui/skeleton";
import { ShellHeading } from "@/components/layout/shell-heading";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { useOnlineSessionCounts } from "@/hooks/use-live-sessions";
import { useRealtime } from "@/hooks/use-realtime";
import { trafficApi } from "@/lib/api/endpoints";
import { actorCacheKey, currentActorCacheKey } from "@/lib/auth/query-cache";
import { liveTotals } from "@/lib/live-totals";
import { CHART_REFRESH_MS, invalidateOnRealtimeEvent, isFullRefreshRealtimeReason } from "@/lib/realtime-config";
import { formatBytes } from "@/lib/utils";
import styles from "@/app/dashboard/dashboard.module.css";

export function ResellerOverview() {
  const { t } = useI18n();
  const session = useAdminSession();
  const actor = session ? actorCacheKey(session) : currentActorCacheKey();
  const queryClient = useQueryClient();
  const summaryKey = ["traffic", "summary", actor] as const;
  const summary = useQuery({
    queryKey: summaryKey,
    queryFn: trafficApi.summary,
    staleTime: CHART_REFRESH_MS,
    refetchOnMount: true,
    refetchInterval: CHART_REFRESH_MS,
    refetchIntervalInBackground: false,
  });
  const seriesKey = ["traffic", "reseller-series", actor] as const;
  const protocolsKey = ["traffic", "reseller-protocols", actor] as const;
  const series = useQuery({ queryKey: seriesKey, queryFn: trafficApi.resellerSeries, staleTime: 30_000, refetchOnMount: true, refetchInterval: 30_000, refetchIntervalInBackground: false });
  const protocols = useQuery({ queryKey: protocolsKey, queryFn: trafficApi.resellerProtocols, staleTime: CHART_REFRESH_MS, refetchOnMount: true, refetchInterval: CHART_REFRESH_MS, refetchIntervalInBackground: false });
  const online = useOnlineSessionCounts();
  const { status } = useRealtime("dashboard", (reason) => {
    const catchup = isFullRefreshRealtimeReason(reason);
    if (catchup || reason === "users_changed") {
      invalidateOnRealtimeEvent(queryClient, summaryKey, reason);
      invalidateOnRealtimeEvent(queryClient, seriesKey, reason);
    }
    if (catchup || reason === "users_changed" || reason === "traffic_ingest") {
      invalidateOnRealtimeEvent(queryClient, protocolsKey, reason);
    }
    if (catchup || reason?.startsWith("session_")) {
      invalidateOnRealtimeEvent(queryClient, ["sessions", "online-counts", actor], reason);
    }
  });
  const live = online.data ? liveTotals(online.data) : null;
  const download = summary.data?.traffic_today_down;
  const upload = summary.data?.traffic_today_up;
  const scale = Math.max(1, download ?? 0, upload ?? 0);

  return (
    <div className={`page-stack ${styles.overview}`} data-overview-redesign data-reseller-overview>
      <ShellHeading><PageHeader title={t("dashboard.title")} description={t("dashboard.descriptionReseller")} /></ShellHeading>
      <div className={styles.pageToolbar} data-overview-page-toolbar>
        <RealtimeIndicator status={status} />
      </div>
      {(summary.isError && !summary.data) || (online.isError && !online.data) ? (
        <ErrorState message={t("dashboard.statsLoadError")} onRetry={() => {
          void summary.refetch();
          void online.refetch();
        }} />
      ) : null}
      <div className={`${styles.stats} ${styles.resellerStats}`}>
        <StatCard title={t("dashboard.yourUsers")} value={summary.data?.total_users ?? "—"} icon={Users} loading={summary.isLoading} />
        <StatCard title={t("dashboard.enabledAccounts")} value={summary.data?.active_users ?? "—"} icon={Users} loading={summary.isLoading} />
        <StatCard title={t("dashboard.usersOnline")} value={live?.users ?? "—"} icon={Users} loading={online.isLoading} />
        <StatCard title={t("dashboard.liveSessions")} value={live?.sessions ?? "—"} icon={Activity} loading={online.isLoading} />
      </div>
      <Card className="enterprise-card">
        <CardHeader><CardTitle>{t("dashboard.trafficToday")}</CardTitle></CardHeader>
        <CardContent className={styles.resellerTraffic}>
          {([["subscription.download", download], ["subscription.upload", upload]] as const).map(([label, amount]) => (
            <div key={label} className={styles.trafficDirection}>
              <span>{t(label)}</span>
              <bdi dir="ltr">{amount == null ? "—" : formatBytes(amount)}</bdi>
              {amount != null ? <meter aria-label={t(label)} aria-valuetext={formatBytes(amount)} min={0} max={scale} value={amount} /> : null}
            </div>
          ))}
        </CardContent>
      </Card>
      <div className={styles.resellerExtra}>
        <Card className="enterprise-card min-w-0">
          <CardHeader><CardTitle>{t("dashboard.resellerTrafficTrend")}</CardTitle></CardHeader>
          <CardContent>
            {series.isError && !series.data ? <ErrorState onRetry={() => void series.refetch()} /> :
              series.isPending ? <Skeleton className="h-40 w-full" /> :
                <TrafficTrendBars data={series.data?.series ?? []} range="daily" />}
          </CardContent>
        </Card>
        <Card className="enterprise-card min-w-0" data-reseller-protocol-usage>
          <CardHeader>
            <CardTitle>{t("traffic.byProtocol")}</CardTitle>
            <CardDescription>{t("dashboard.resellerProtocolUsageDesc")}</CardDescription>
          </CardHeader>
          <CardContent>
            {protocols.isError && !protocols.data ? <ErrorState onRetry={() => void protocols.refetch()} /> :
              protocols.isPending ? <Skeleton className="h-40 w-full" /> :
                <TrafficProtocolPanel items={protocols.data?.by_protocol ?? []} />}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
