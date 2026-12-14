"use client";

import Link from "next/link";
import { useQuery, useQueryClient, keepPreviousData } from "@tanstack/react-query";
import { Activity, AlertTriangle, CircleAlert, FileText } from "lucide-react";
import { EmptyState } from "@/components/enterprise/empty-state";
import { ErrorState } from "@/components/enterprise/error-state";
import { canAccessLogs } from "@/components/layout/nav-items";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { usePanelPath } from "@/components/providers/panel-prefix-provider";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { useLiveSessions } from "@/hooks/use-live-sessions";
import { useRealtime } from "@/hooks/use-realtime";
import { sessionBytes } from "@/lib/session-analytics";
import { actorCacheKey, currentActorCacheKey } from "@/lib/auth/query-cache";
import {
  invalidateOnRealtimeEvent,
  isPassiveRealtimeReason,
  CHART_REFRESH_MS,
  LIST_REFRESH_MS,
} from "@/lib/realtime-config";
import { auditApi, eventsApi, trafficApi } from "@/lib/api/endpoints";
import { translateAuditAction, translateSource } from "@/lib/logs/labels";
import { protocolLabel } from "@/lib/protocol-labels";
import { isResellerProtocolAllowed } from "@/lib/reseller-scope";
import { useResellerScope } from "@/hooks/use-reseller-scope";
import { formatBytes, formatDate } from "@/lib/utils";
import type { AdminSession, TrafficRankItem } from "@/types/api";

function RankList({
  title,
  items,
  formatValue,
  href,
  loading,
  error,
  errorMessage,
  emptyMessage,
  viewAllLabel,
  onRetry,
}: {
  title: string;
  items: { id: string; label: string; value: number }[];
  formatValue: (n: number) => string;
  href?: string;
  loading?: boolean;
  error?: boolean;
  onRetry?: () => void;
  errorMessage: string;
  emptyMessage: string;
  viewAllLabel: string;
}) {
  return (
    <Card className="enterprise-card h-full">
      <CardHeader className="pb-2">
        <CardTitle className="text-base">{title}</CardTitle>
      </CardHeader>
      <CardContent>
        {loading ? (
          <Skeleton className="h-32 w-full" />
        ) : error ? (
          <ErrorState message={errorMessage} onRetry={onRetry} className="py-6" />
        ) : items.length === 0 ? (
          <p className="text-sm text-muted-foreground">{emptyMessage}</p>
        ) : (
          <ol className="space-y-2">
            {items.map((item, i) => (
              <li key={item.id} className="flex items-center justify-between gap-2 text-sm">
                <span className="truncate">
                  <span className="me-2 text-muted-foreground">{i + 1}.</span>
                  {item.label}
                </span>
                <span className="shrink-0 font-medium tabular-nums">{formatValue(item.value)}</span>
              </li>
            ))}
          </ol>
        )}
        {href && !error ? (
          <Link href={href} className="mt-3 inline-block text-xs text-accent-text hover:underline">
            {viewAllLabel}
          </Link>
        ) : null}
      </CardContent>
    </Card>
  );
}

function SessionRow({ s }: { s: AdminSession }) {
  return (
    <li className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 border-b border-border/40 py-2 text-sm last:border-0">
      <span className="user-name min-w-0 break-words font-medium">{s.username}</span>
      <span className="min-w-0 break-words text-muted-foreground">
        {protocolLabel(s.protocol)} · {s.node_name}
      </span>
      <span className="shrink-0 text-xs text-muted-foreground">{formatBytes(sessionBytes(s))}</span>
    </li>
  );
}

function rankItemsFromTraffic(items: TrafficRankItem[], limit = 5) {
  return items.slice(0, limit).map((item) => ({
    id: String(item.id),
    label: item.label,
    value: item.total_bytes,
  }));
}

export function DashboardPanels({ isReseller = false }: { isReseller?: boolean }) {
  const { t } = useI18n();
  const path = usePanelPath();
  const queryClient = useQueryClient();
  const session = useAdminSession();
  const { allowedProtocols } = useResellerScope();
  const actor = session ? actorCacheKey(session) : currentActorCacheKey();
  const sessionsQuery = useLiveSessions(true, { limit: 50, slowPoll: true });
  const sessions = sessionsQuery.data ?? [];

  const canSeeLogs = canAccessLogs(session?.permissions);

  useRealtime(
    "logs",
    (reason) => {
      if (isPassiveRealtimeReason(reason)) return;
      invalidateOnRealtimeEvent(queryClient, ["audit-logs"], reason);
      invalidateOnRealtimeEvent(queryClient, ["panel-events"], reason);
    },
    undefined,
    canSeeLogs,
  );

  const trafficRankQuery = useQuery({
    queryKey: ["traffic", "analytics", "daily", actor],
    queryFn: () => trafficApi.analytics("daily"),
    staleTime: 0,
    placeholderData: keepPreviousData,
    refetchOnWindowFocus: false,
    refetchInterval: CHART_REFRESH_MS,
    refetchIntervalInBackground: false,
  });

  const auditQuery = useQuery({
    queryKey: ["audit-logs", "recent"],
    queryFn: () => auditApi.list({ limit: 5 }),
    staleTime: 0,
    refetchInterval: LIST_REFRESH_MS,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: false,
    enabled: canSeeLogs,
  });

  const eventsQuery = useQuery({
    queryKey: ["panel-events", "recent"],
    queryFn: () => eventsApi.list({ limit: 5, severity: "error" }),
    staleTime: 0,
    refetchInterval: LIST_REFRESH_MS,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: false,
    enabled: canSeeLogs,
  });

  const eventsSummaryQuery = useQuery({
    queryKey: ["panel-events", "summary", 168],
    queryFn: () => eventsApi.summary(168),
    staleTime: 0,
    refetchInterval: LIST_REFRESH_MS,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: false,
    enabled: canSeeLogs,
  });

  const topUsers = rankItemsFromTraffic(trafficRankQuery.data?.top_users ?? [], 5);
  const topNodes = rankItemsFromTraffic(trafficRankQuery.data?.top_nodes ?? [], 5);
  const protocols = (trafficRankQuery.data?.summary?.live_by_protocol ?? [])
    .filter((item) => isResellerProtocolAllowed(allowedProtocols, item.protocol))
    .map((item) => ({ id: item.protocol, label: protocolLabel(item.protocol), value: item.total_bytes }))
    .sort((a, b) => b.value - a.value);
  const recentSessions = sessions.slice(0, 5);
  const audit = auditQuery.data?.items ?? [];
  const recentEvents = eventsQuery.data?.items ?? [];
  const eventSummary = eventsSummaryQuery.data;

  const sessionsLoading = sessionsQuery.isLoading && !sessionsQuery.data;
  const ranksLoading = trafficRankQuery.isLoading && !trafficRankQuery.data;

  function severityLabel(severity: string): string {
    if (severity === "error") return t("dashboard.panels.severityError");
    if (severity === "warn") return t("dashboard.panels.severityWarn");
    if (severity === "info") return t("dashboard.panels.severityInfo");
    return severity;
  }

  return (
    <div data-dashboard-panels className="min-w-0">
      <div data-dashboard-panel-group className="grid min-w-0 gap-4 lg:grid-cols-2">
        <RankList
          title={t("dashboard.panels.topUsers")}
          items={topUsers}
          formatValue={formatBytes}
          href={path("/traffic")}
          loading={ranksLoading}
          error={trafficRankQuery.isError && !trafficRankQuery.data}
          onRetry={() => void trafficRankQuery.refetch()}
          errorMessage={t("dashboard.panels.rankingsLoadError")}
          emptyMessage={t("dashboard.panels.noDataYet")}
          viewAllLabel={t("dashboard.panels.viewAll")}
        />
        <RankList
          title={isReseller ? t("dashboard.panels.topNodesReseller") : t("dashboard.panels.topNodesAdmin")}
          items={topNodes}
          formatValue={formatBytes}
          href={isReseller ? path("/sessions") : path("/nodes")}
          loading={ranksLoading}
          error={trafficRankQuery.isError && !trafficRankQuery.data}
          onRetry={() => void trafficRankQuery.refetch()}
          errorMessage={t("dashboard.panels.rankingsLoadError")}
          emptyMessage={t("dashboard.panels.noDataYet")}
          viewAllLabel={t("dashboard.panels.viewAll")}
        />
      </div>

      <div data-dashboard-panel-group className={canSeeLogs ? "grid min-w-0 gap-4 lg:grid-cols-2" : "grid min-w-0 gap-4"}>
        <Card className="enterprise-card">
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-base">{t("dashboard.panels.recentSessions")}</CardTitle>
            <Activity data-overview-section-icon className="h-4 w-4 text-muted-foreground" aria-hidden />
          </CardHeader>
          <CardContent>
            {sessionsLoading ? (
              <Skeleton className="h-24 w-full" />
            ) : sessionsQuery.isError && sessions.length === 0 ? (
              <ErrorState
                message={t("dashboard.panels.sessionsLoadError")}
                onRetry={() => void sessionsQuery.refetch()}
                className="py-6"
              />
            ) : recentSessions.length === 0 ? (
              <EmptyState
                className="py-6"
                icon={Activity}
                title={t("dashboard.panels.noActiveSessions")}
                description={t("dashboard.panels.sessionsEmptyDesc")}
              />
            ) : (
              <ul>
                {recentSessions.map((s) => (
                  <SessionRow key={`${s.node_id}-${s.protocol}-${s.session_id}`} s={s} />
                ))}
              </ul>
            )}
            <Link href={path("/sessions")} className="mt-2 inline-block text-xs text-accent-text hover:underline">
              {t("dashboard.panels.openSessions")}
            </Link>
          </CardContent>
        </Card>

        {canSeeLogs ? (
          <Card className="enterprise-card">
            <CardHeader className="flex flex-row items-center justify-between pb-2">
              <CardTitle className="text-base">{t("dashboard.panels.operationalEvents")}</CardTitle>
              <AlertTriangle data-overview-section-icon className="h-4 w-4 text-muted-foreground" aria-hidden />
            </CardHeader>
            <CardContent>
              {eventsQuery.isLoading && !eventsQuery.data ? (
                <Skeleton className="h-24 w-full" />
              ) : eventsQuery.isError && !eventsQuery.data ? (
                <ErrorState
                  message={t("dashboard.panels.eventsLoadError")}
                  onRetry={() => void eventsQuery.refetch()}
                  className="py-6"
                />
              ) : (
                <>
                  <p className="mb-3 text-xs text-muted-foreground">
                    {eventsSummaryQuery.isLoading ? (
                      <Skeleton className="inline-block h-3 w-40" />
                    ) : (
                      <>
                        {t("dashboard.panels.last7d")}{" "}
                        <span className="tabular-nums text-destructive">
                          {t("dashboard.panels.errorsCount", { count: eventSummary?.error_count ?? 0 })}
                        </span>
                      </>
                    )}
                  </p>
                  {recentEvents.length === 0 ? (
                    <EmptyState
                      className="py-6"
                      icon={CircleAlert}
                      title={t("dashboard.panels.noRecentEvents")}
                      description={t("dashboard.panels.eventsQuietDesc")}
                    />
                  ) : (
                    <ul className="space-y-2 text-sm">
                      {recentEvents.map((event) => (
                        <li key={event.id} className="border-b border-border/40 pb-2 last:border-0">
                          <div className="flex items-center gap-2">
                            <Badge
                              variant={
                                event.severity === "error"
                                  ? "destructive"
                                  : event.severity === "warn"
                                    ? "warning"
                                    : "default"
                              }
                              className="font-mono text-[10px] uppercase"
                            >
                              {severityLabel(event.severity)}
                            </Badge>
                            <span className="text-xs text-muted-foreground">
                              {translateSource(event.source, t)}
                            </span>
                          </div>
                          <p className="mt-1 line-clamp-2">{event.message}</p>
                          <p className="text-xs text-muted-foreground">{formatDate(event.created_at)}</p>
                        </li>
                      ))}
                    </ul>
                  )}
                  <Link
                    href={path("/logs?tab=events")}
                    className="mt-2 inline-block text-xs text-accent-text hover:underline"
                  >
                    {t("dashboard.panels.openEvents")}
                  </Link>
                </>
              )}
            </CardContent>
          </Card>
        ) : null}
      </div>

      {canSeeLogs ? (
        <div data-dashboard-panel-group className="grid min-w-0 gap-4">
          <Card className="enterprise-card">
            <CardHeader className="flex flex-row items-center justify-between pb-2">
              <CardTitle className="text-base">{t("dashboard.panels.recentAudit")}</CardTitle>
              <FileText data-overview-section-icon className="h-4 w-4 text-muted-foreground" aria-hidden />
            </CardHeader>
            <CardContent>
              {auditQuery.isLoading && !auditQuery.data ? (
                <Skeleton className="h-24 w-full" />
              ) : auditQuery.isError && !auditQuery.data ? (
                <ErrorState
                  message={t("dashboard.panels.auditLoadError")}
                  onRetry={() => void auditQuery.refetch()}
                  className="py-6"
                />
              ) : audit.length === 0 ? (
                <EmptyState className="py-6" icon={FileText} title={t("dashboard.panels.noAuditEntries")} />
              ) : (
                <ul className="space-y-2 text-sm">
                  {audit.map((log) => (
                    <li key={log.id} className="border-b border-border/40 pb-2 last:border-0">
                      <p className="font-mono text-xs">{log.action}</p>
                      <p className="text-xs text-muted-foreground">{translateAuditAction(log.action, t)}</p>
                      <p className="text-muted-foreground">
                        {log.target_type}
                        {log.target_id ? ` #${log.target_id}` : ""} · {formatDate(log.created_at)}
                      </p>
                    </li>
                  ))}
                </ul>
              )}
              <Link href={path("/logs?tab=audit")} className="mt-2 inline-block text-xs text-accent-text hover:underline">
                {t("dashboard.panels.openAudit")}
              </Link>
            </CardContent>
          </Card>
        </div>
      ) : null}

      <Card className="enterprise-card">
        <CardHeader className="flex flex-row items-center gap-2 pb-2">
          <CardTitle className="text-base">{t("dashboard.panels.protocolDistribution")}</CardTitle>
        </CardHeader>
        <CardContent>
          {ranksLoading ? (
            <Skeleton className="h-16 w-full" />
          ) : trafficRankQuery.isError && !trafficRankQuery.data ? (
            <ErrorState message={t("dashboard.panels.sessionsLoadError")} onRetry={() => void trafficRankQuery.refetch()} />
          ) : protocols.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              {t("dashboard.panels.protocolEmpty")}
            </p>
          ) : (
            <div className="flex flex-wrap gap-3">
              {protocols.map((p) => (
                <span key={p.id} className="rounded-lg surface-sunken px-3 py-2 text-sm">
                  <span className="font-medium">{p.label}</span>
                  <span className="ms-2 text-muted-foreground">{formatBytes(p.value)}</span>
                </span>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
