"use client";

import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient, keepPreviousData } from "@tanstack/react-query";
import { Activity, LayoutGrid, List, RefreshCw, Search, Unplug } from "lucide-react";
import { toast } from "sonner";
import { PageHeader } from "@/components/enterprise/page-header";
import { ShellHeading } from "@/components/layout/shell-heading";
import { OffsetPagination } from "@/components/enterprise/offset-pagination";
import { RealtimeIndicator } from "@/components/enterprise/realtime-indicator";
import { TableSkeleton } from "@/components/enterprise/table-skeleton";
import { EmptyState } from "@/components/enterprise/empty-state";
import { ErrorState } from "@/components/enterprise/error-state";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { ProtocolBadge } from "@/components/users/protocol-badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { SessionsListFilters } from "@/components/sessions/sessions-list-filters";
import { Input } from "@/components/ui/input";
import { useSessionsFilters } from "@/hooks/use-sessions-filters";
import { usePersistedViewMode } from "@/hooks/use-persisted-view-mode";
import { useResellerScope } from "@/hooks/use-reseller-scope";
import { isResellerProtocolAllowed } from "@/lib/reseller-scope";
import {
  parseSessionProtocolFilter,
  serializeSessionProtocolFilter,
  type SessionActiveFilter,
} from "@/lib/sessions-list-filters";
import { useRealtime } from "@/hooks/use-realtime";
import { ApiError } from "@/lib/api/client";
import { nodesApi, sessionsApi } from "@/lib/api/endpoints";
import { actorCacheKey, currentActorCacheKey } from "@/lib/auth/query-cache";
import { nodeDisplayName } from "@/lib/node-utils";
import { canWriteUsers } from "@/lib/permissions";
import {
  LIST_QUERY_STALE_MS,
  LIVE_POLL_MS,
  invalidateOnRealtimeEvent,
  isPassiveRealtimeReason,
} from "@/lib/realtime-config";
import { cn, formatBytes, formatDatePrecise } from "@/lib/utils";
import type { AdminSession } from "@/types/api";
import styles from "./sessions.module.css";
import userStyles from "@/components/users/users.module.css";

const PAGE_SIZE = 50;

function SessionRow({
  s,
  canDisconnect,
  disconnectingId,
  onDisconnect,
}: {
  s: AdminSession;
  canDisconnect: boolean;
  disconnectingId: string | null;
  onDisconnect: (session: AdminSession) => void;
}) {
  const { t } = useI18n();
  const busy = disconnectingId === s.session_id;
  return (
    <tr className={`data-row ${styles.row}`} data-session-active={s.active}>
      <td className={styles.user}>
        <span className={styles.mobileLabel}>{t("sessions.user")}</span>
        <bdi dir="ltr" className="user-name">{s.username}</bdi>
      </td>
      <td className={styles.protocol}>
        <span className={styles.mobileLabel}>{t("sessions.protocol")}</span>
        <ProtocolBadge protocol={s.protocol} />
      </td>
      <td className={styles.node}><span className={styles.mobileLabel}>{t("sessions.node")}</span><span>{s.node_name}</span></td>
      <td className={styles.down}><span className={styles.mobileLabel}>{t("sessions.columns.down")}</span><bdi dir="ltr">{formatBytes(s.bytes_down)}</bdi></td>
      <td className={styles.up}><span className={styles.mobileLabel}>{t("sessions.columns.up")}</span><bdi dir="ltr">{formatBytes(s.bytes_up)}</bdi></td>
      <td className={styles.ip}><span className={styles.mobileLabel}>{t("sessions.columns.clientIp")}</span><bdi dir="ltr">{s.client_ip ? s.client_ip : t("sessions.noClientIp")}</bdi></td>
      <td className={styles.connected}>
        <span className={styles.mobileLabel}>{t("sessions.connected")}</span>
        <div className={styles.connectionDetails}>
          <bdi dir="ltr">{formatDatePrecise(s.connected_at)}</bdi>
          <span className={styles.status} data-active={s.active}>{t(s.active ? "common.active" : "common.inactive")}</span>
          {s.last_seen ? <span className={styles.lastSeen}>{t("sessions.lastSeen")}: <bdi dir="ltr">{formatDatePrecise(s.last_seen)}</bdi></span> : null}
        </div>
      </td>
      {canDisconnect ? (
        <td className={styles.actions}>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            className={styles.disconnect}
            disabled={busy || !s.active}
            title={t("sessions.disconnectTitle")}
            onClick={() => { if (s.active) onDisconnect(s); }}
          >
            <Unplug className={cn("me-1.5 h-3.5 w-3.5", busy && "animate-pulse")} />
            {busy ? t("sessions.busy") : t("sessions.disconnect")}
          </Button>
        </td>
      ) : null}
    </tr>
  );
}

export default function SessionsPageContent() {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const session = useAdminSession();
  const { allowedProtocols, isReseller, scopeReady } = useResellerScope();
  const actor = session ? actorCacheKey(session) : currentActorCacheKey();
  const canDisconnect = canWriteUsers(session?.permissions);
  const [disconnectingId, setDisconnectingId] = useState<string | null>(null);
  const { mode, setMode } = usePersistedViewMode("apadana:sessions-view", "table");
  const [refreshing, setRefreshing] = useState(false);

  const {
    page,
    protocolFilter,
    nodeFilter,
    activeFilter,
    usernameDebounced,
    usernameDraft,
    setUsernameDraft,
    patchFilters,
    syncUsernameUrl,
    setPage,
  } = useSessionsFilters();
  const [queryUsername, setQueryUsername] = useState(usernameDebounced);

  const selectedProtocols = useMemo(
    () => parseSessionProtocolFilter(protocolFilter),
    [protocolFilter],
  );
  const activeSessionFilter: SessionActiveFilter = activeFilter === "all" ? "all" : "active";

  useEffect(() => {
    if (isReseller && !scopeReady) return;
    const next = selectedProtocols.filter((id) => isResellerProtocolAllowed(allowedProtocols, id));
    if (next.length === selectedProtocols.length) return;
    patchFilters({ protocol: serializeSessionProtocolFilter(next) });
  }, [allowedProtocols, selectedProtocols, patchFilters, isReseller, scopeReady]);

  useEffect(() => {
    setQueryUsername(usernameDebounced);
  }, [usernameDebounced]);

  const flushUsernameQuery = () => {
    setQueryUsername(usernameDraft.trim());
  };

  const nodesQuery = useQuery({
    queryKey: ["nodes", isReseller ? "assignable" : "filter-options"],
    queryFn: () => nodesApi.list(isReseller ? { assignable: true } : undefined),
    enabled: !isReseller || scopeReady,
    staleTime: 60_000,
  });

  useEffect(() => {
    if (nodeFilter === "all" || nodesQuery.data == null) return;
    if (nodesQuery.data.some((item) => String(item.id) === nodeFilter)) return;
    patchFilters({ node: "all" });
  }, [nodeFilter, nodesQuery.data, patchFilters]);

  const query = useQuery({
    queryKey: [
      "sessions",
      "page",
      actor,
      page,
      queryUsername,
      protocolFilter,
      nodeFilter,
      activeFilter,
    ],
    queryFn: () =>
      sessionsApi.listPage({
        active_only: activeFilter !== "all",
        username: queryUsername || undefined,
        protocol: selectedProtocols.length ? selectedProtocols.join(",") : undefined,
        node_id:
          nodeFilter !== "all" && /^\d+$/.test(nodeFilter) ? Number(nodeFilter) : undefined,
        limit: PAGE_SIZE,
        offset: (page - 1) * PAGE_SIZE,
      }),
    staleTime: LIST_QUERY_STALE_MS,
    refetchInterval: LIVE_POLL_MS,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: false,
    refetchOnReconnect: true,
    refetchOnMount: true,
    placeholderData: keepPreviousData,
  });

  const { status } = useRealtime("sessions", (reason) => {
    if (isPassiveRealtimeReason(reason)) return;
    invalidateOnRealtimeEvent(queryClient, ["sessions", "page"], reason);
  });

  async function handleRefresh() {
    setRefreshing(true);
    try {
      await query.refetch();
    } finally {
      setRefreshing(false);
    }
  }

  const headerActions = (
    <div className={styles.pageActions}>
      <RealtimeIndicator status={status} />
      <div className="flex gap-1">
        <Button
          variant={mode === "grid" ? "secondary" : "ghost"}
          size="sm"
          className={styles.viewButton}
          onClick={() => setMode("grid")}
          aria-label={t("common.gridView")}
          aria-pressed={mode === "grid"}
          title={t("common.gridView")}
        >
          <LayoutGrid className="h-4 w-4" />
        </Button>
        <Button
          variant={mode === "table" ? "secondary" : "ghost"}
          size="sm"
          className={styles.viewButton}
          onClick={() => setMode("table")}
          aria-label={t("common.tableView")}
          aria-pressed={mode === "table"}
          title={t("common.tableView")}
        >
          <List className="h-4 w-4" />
        </Button>
      </div>
      <Button
        variant="outline"
        size="sm"
        disabled={refreshing}
        onClick={() => void handleRefresh()}
        data-panel-icon-button
        aria-label={t("common.refresh")}
        title={t("common.refresh")}
      >
        <RefreshCw className={cn("h-4 w-4", refreshing && "animate-spin")} />
        <span className="sr-only sm:not-sr-only sm:inline">{t("common.refresh")}</span>
      </Button>
    </div>
  );

  const disconnectMutation = useMutation({
    mutationFn: (sessionRow: AdminSession) =>
      sessionsApi.disconnect(sessionRow.session_id, {
        user_id: sessionRow.user_id,
        protocol: sessionRow.protocol,
        node_id: sessionRow.node_id,
      }),
    onMutate: (sessionRow) => {
      setDisconnectingId(sessionRow.session_id);
    },
    onSuccess: (data, sessionRow) => {
      if (data.pending || data.message === "disconnecting") {
        toast.message(t("sessions.toasts.disconnectPending", { username: sessionRow.username }));
        return;
      }
      if (!data.accepted) {
        toast.error(t("sessions.toasts.disconnectFailedNamed", { username: sessionRow.username }));
        return;
      }
      toast.success(t("sessions.toasts.disconnectSuccess", { username: sessionRow.username }));
      queryClient.setQueriesData<{ items?: AdminSession[]; total: number | null }>(
        { queryKey: ["sessions", "page"] },
        (current) => {
          if (!current?.items) return current;
          const items = current.items.filter((row) => row.session_id !== sessionRow.session_id);
          if (items.length === current.items.length) return current;
          return { ...current, items, total: current.total == null ? null : Math.max(0, current.total - 1) };
        },
      );
      const stillThere = queryClient.getQueriesData<{ items?: AdminSession[] }>({ queryKey: ["sessions", "page"] })
        .some(([, data]) => data?.items?.some((row) => row.user_id === sessionRow.user_id));
      if (!stillThere) {
        queryClient.setQueriesData<number[]>({ queryKey: ["sessions", "online-user-ids"] }, (current) =>
          current?.filter((id) => id !== sessionRow.user_id));
      }
    },
    onError: (err) => {
      toast.error(err instanceof ApiError ? err.message : t("sessions.toasts.disconnectError"));
    },
    onSettled: () => {
      setDisconnectingId(null);
    },
  });

  const sessions = useMemo(() => query.data?.items ?? [], [query.data]);
  const totalCount = query.data?.total ?? (page - 1) * PAGE_SIZE + sessions.length;
  const filtersApplied =
    queryUsername.length > 0 ||
    protocolFilter !== "all" ||
    nodeFilter !== "all" ||
    activeFilter !== "active";

  const nodeOptions = useMemo(() => {
    const items = [
      { value: "all", label: t("sessions.filters.allNodes") },
      ...(nodesQuery.data ?? []).map((node) => ({
        value: String(node.id),
        label: nodeDisplayName(node),
      })),
    ];
    if (nodeFilter !== "all" && !items.some((item) => item.value === nodeFilter)) {
      items.push({ value: nodeFilter, label: `#${nodeFilter}` });
    }
    return items;
  }, [nodeFilter, nodesQuery.data, t]);

  const filterBar = (
    <div className={styles.toolbar}>
      <div className={styles.search} data-users-search>
        <Search className="absolute start-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
        <Input
          id="sessions-username-filter"
          className="ps-9"
          placeholder={t("sessions.filters.searchUsername")}
          value={usernameDraft}
          onChange={(e) => setUsernameDraft(e.target.value)}
          onKeyDown={(event) => {
            if (event.key !== "Enter") return;
            event.preventDefault();
            flushUsernameQuery();
            syncUsernameUrl();
          }}
          onBlur={() => {
            syncUsernameUrl();
            flushUsernameQuery();
          }}
          aria-label={t("sessions.filters.searchUsername")}
        />
      </div>
      <SessionsListFilters
        protocols={selectedProtocols}
        node={nodeFilter}
        active={activeSessionFilter}
        allowedProtocols={allowedProtocols}
        nodeOptions={nodeOptions}
        onChange={(updates) => patchFilters(updates)}
      />
      {headerActions}
    </div>
  );

  const showInitialSkeleton = query.isLoading && sessions.length === 0;

  return (
    <div className={`${userStyles.users} ${styles.page}`} data-sessions-page>
      <ShellHeading><PageHeader title={t("sessions.title")} description={t("sessions.description")} /></ShellHeading>

      <Card className="enterprise-card min-w-0 overflow-hidden">
        <CardContent className={styles.content} data-users-list-content>
          {filterBar}

          {query.isError ? (
            <ErrorState message={t("sessions.loadError")} onRetry={() => void query.refetch()} />
          ) : showInitialSkeleton ? (
            <TableSkeleton rows={8} cols={canDisconnect ? 8 : 7} />
          ) : sessions.length === 0 ? (
            <EmptyState
              icon={Activity}
              title={filtersApplied ? t("sessions.emptyFilteredTitle") : t("sessions.noSessions")}
              description={
                filtersApplied ? t("sessions.emptyFilteredDesc") : t("sessions.noSessionsDesc")
              }
            />
          ) : (
            <div className="space-y-4">
              <div className={styles.tableRegion} data-view={mode}>
                <table className={styles.table}>
                  <thead>
                    <tr>
                      <th className="pb-2 pe-3">{t("sessions.user")}</th>
                      <th className="pb-2 pe-3">{t("sessions.protocol")}</th>
                      <th className="pb-2 pe-3">{t("sessions.node")}</th>
                      <th className="pb-2 pe-3">{t("sessions.columns.down")}</th>
                      <th className="pb-2 pe-3">{t("sessions.columns.up")}</th>
                      <th className="pb-2 pe-3">{t("sessions.columns.clientIp")}</th>
                      <th className="pb-2 pe-3">{t("sessions.connected")}</th>
                      {canDisconnect ? <th className="pb-2 text-end">{t("common.actions")}</th> : null}
                    </tr>
                  </thead>
                  <tbody>
                    {sessions.map((s) => (
                      <SessionRow
                        key={`${s.node_id}:${s.protocol}:${s.user_id}:${s.session_id}`}
                        s={s}
                        canDisconnect={canDisconnect}
                        disconnectingId={disconnectingId}
                        onDisconnect={(sessionRow) => disconnectMutation.mutate(sessionRow)}
                      />
                    ))}
                  </tbody>
                </table>
              </div>

              <OffsetPagination
                page={page}
                pageSize={PAGE_SIZE}
                totalCount={totalCount}
                disabled={query.isFetching}
                onPageChange={(target) => setPage(Math.max(1, target))}
                className={styles.pagination}
                emptyLabel={t("sessions.paginationEmpty")}
                isolateRange
              />
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
