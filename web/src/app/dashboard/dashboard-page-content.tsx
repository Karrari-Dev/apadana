"use client";

import dynamic from "next/dynamic";
import { useQuery, useQueryClient, keepPreviousData } from "@tanstack/react-query";
import { Activity, Network, TrendingUp, Users } from "lucide-react";
import { DashboardPanels } from "@/components/dashboard/dashboard-panels";
import { ServerPanel } from "@/components/dashboard/server-panel";
import { ErrorBoundary } from "@/components/error-boundary";
import { ErrorState } from "@/components/enterprise/error-state";
import { PageHeader } from "@/components/enterprise/page-header";
import { RealtimeIndicator } from "@/components/enterprise/realtime-indicator";
import { ShellHeading } from "@/components/layout/shell-heading";
import { StatCard } from "@/components/enterprise/stat-card";
import { ResellerOverview } from "@/components/dashboard/reseller-overview";
import { OpenVpnCertExpiryBanner } from "@/components/dashboard/openvpn-cert-expiry-banner";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { useOnlineSessionCounts } from "@/hooks/use-live-sessions";
import { liveTotals } from "@/lib/live-totals";
import { useRealtime } from "@/hooks/use-realtime";
import { actorCacheKey, currentActorCacheKey } from "@/lib/auth/query-cache";
import { canAccessPanelBackup } from "@/lib/permissions";
import { nodeIsCommandable, nodesNeedingAttention } from "@/lib/node-health-alert";
import { splitNodes } from "@/lib/node-utils";
import { nodesApi, trafficApi } from "@/lib/api/endpoints";
import {
  invalidateOnRealtimeEvent,
  isFullRefreshRealtimeReason,
  isPassiveRealtimeReason,
  CHART_REFRESH_MS,
  NODES_REFRESH_MS,
} from "@/lib/realtime-config";
import { formatBytes } from "@/lib/utils";
import styles from "./dashboard.module.css";

const OverviewBackupDialog = dynamic(
  () => import("@/components/dashboard/overview-backup-dialog").then((m) => m.OverviewBackupDialog),
  { ssr: false },
);

export default function DashboardPageContent() {
  const session = useAdminSession();
  return session?.role === "reseller" ? <ResellerOverview key={session.id} /> : <AdminOverview />;
}

function AdminOverview() {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const session = useAdminSession();
  const actor = session ? actorCacheKey(session) : currentActorCacheKey();
  const showBackup = canAccessPanelBackup(session?.permissions);

  const { status: dashboardRealtime } = useRealtime("dashboard", (reason) => {
    if (isPassiveRealtimeReason(reason)) return;
    const fullRefresh = isFullRefreshRealtimeReason(reason);
    if (reason?.startsWith("node_") || fullRefresh) {
      invalidateOnRealtimeEvent(queryClient, ["nodes"], reason);
    }
    if (
      reason?.startsWith("traffic_") ||
      reason === "users_changed" ||
      reason?.startsWith("session_") ||
      fullRefresh
    ) {
      invalidateOnRealtimeEvent(queryClient, ["traffic", "summary"], reason);
      invalidateOnRealtimeEvent(queryClient, ["traffic", "analytics"], reason);
    }
    if (reason?.startsWith("session_") || fullRefresh) {
      invalidateOnRealtimeEvent(queryClient, ["sessions"], reason);
      invalidateOnRealtimeEvent(queryClient, ["sessions", "online-user-ids"], reason);
      invalidateOnRealtimeEvent(queryClient, ["sessions", "online-counts"], reason);
    }
  });

  const onlineUsersQuery = useOnlineSessionCounts();
  const live = liveTotals(onlineUsersQuery.data);
  const onlineUsers = live.users;

  const nodesQuery = useQuery({
    queryKey: ["nodes"],
    queryFn: () => nodesApi.list(),
    staleTime: NODES_REFRESH_MS,
    refetchOnMount: true,
    refetchOnWindowFocus: false,
    placeholderData: keepPreviousData,
    refetchOnReconnect: true,
    refetchInterval: NODES_REFRESH_MS,
    refetchIntervalInBackground: false,
  });

  const trafficQuery = useQuery({
    queryKey: ["traffic", "summary", actor],
    queryFn: trafficApi.summary,
    staleTime: CHART_REFRESH_MS,
    refetchOnMount: true,
    refetchOnWindowFocus: false,
    placeholderData: keepPreviousData,
    refetchOnReconnect: true,
    refetchInterval: CHART_REFRESH_MS,
    refetchIntervalInBackground: false,
  });

  const summary = trafficQuery.data;
  const allNodes = nodesQuery.data ?? [];
  const { remote: remoteNodes } = splitNodes(allNodes);
  const nodePool = remoteNodes;
  const onlineNodeCount = nodePool.filter((n) => nodeIsCommandable(n)).length;
  const nodesNeedingHelp = nodesNeedingAttention(nodePool).length;
  const activeUsers = summary?.active_users ?? 0;

  const loading =
    (nodesQuery.isLoading && !nodesQuery.data) || (trafficQuery.isLoading && !trafficQuery.data);
  const statsError = (trafficQuery.isError && !trafficQuery.data) || (nodesQuery.isError && !nodesQuery.data);

  return (
    <div className={`page-stack ${styles.overview}`} data-overview-redesign>
      <ShellHeading><PageHeader
        title={t("dashboard.title")}
        description={t("dashboard.descriptionAdmin")}
      /></ShellHeading>
      <div className={styles.pageToolbar} data-overview-page-toolbar>
        <RealtimeIndicator status={dashboardRealtime} />
        <div className="flex min-w-0 items-center gap-2">
          {showBackup ? <OverviewBackupDialog /> : null}
        </div>
      </div>

      <OpenVpnCertExpiryBanner />

      <ErrorBoundary fallbackTitle={t("dashboard.errorBoundary.serverPanel")}>
        <ServerPanel />
      </ErrorBoundary>

      <ErrorBoundary fallbackTitle={t("dashboard.errorBoundary.stats")}>
        {statsError ? (
          <ErrorState
            message={t("dashboard.statsLoadError")}
            onRetry={() => {
              void trafficQuery.refetch();
              void nodesQuery.refetch();
              void onlineUsersQuery.refetch();
            }}
          />
        ) : (
          <div className={styles.stats}>
            <StatCard
              title={t("dashboard.totalUsers")}
              value={summary?.total_users ?? "—"}
              icon={Users}
              loading={loading}
              iconClassName="text-info/80"
            />
            <StatCard
              title={t("dashboard.enabledAccounts")}
              value={loading ? "—" : activeUsers}
              icon={Users}
              loading={loading}
              iconClassName="text-success/80"
              subtitle={t("dashboard.activeInPanel")}
            />
            <StatCard
              title={t("dashboard.liveSessions")}
              value={
                onlineUsersQuery.isError && !onlineUsersQuery.data
                  ? "—"
                  : live.sessions
              }
              icon={Activity}
              loading={onlineUsersQuery.isLoading && !onlineUsersQuery.data}
              iconClassName="text-accent-text/80"
            />
            <StatCard
              title={t("dashboard.usersOnline")}
              value={
                onlineUsersQuery.isError && !onlineUsersQuery.data
                  ? "—"
                  : onlineUsers
              }
              icon={Users}
              loading={onlineUsersQuery.isLoading && !onlineUsersQuery.data}
              subtitle={t("dashboard.fromActiveSessions")}
              iconClassName="text-success/80"
            />
            <StatCard
              title={t("dashboard.remoteNodes")}
              value={`${onlineNodeCount}/${nodePool.length}`}
              icon={Network}
              loading={loading}
              subtitle={
                nodesNeedingHelp > 0
                  ? t("dashboard.nodesNeedAttention", { count: nodesNeedingHelp })
                  : t("dashboard.edgeNodesOnly")
              }
              iconClassName="text-muted-foreground"
            />
            <StatCard
              title={t("dashboard.trafficToday")}
              value={summary ? formatBytes(summary.traffic_today) : "—"}
              icon={TrendingUp}
              loading={loading}
              iconClassName="text-warning/80"
            />
          </div>
        )}
      </ErrorBoundary>

      <ErrorBoundary fallbackTitle={t("dashboard.errorBoundary.panels")}>
        <DashboardPanels />
      </ErrorBoundary>
    </div>
  );
}
