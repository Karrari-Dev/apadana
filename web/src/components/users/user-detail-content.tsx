"use client";

import { useCallback, useMemo, useState, type ReactNode } from "react";
import Link from "next/link";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Download, Link2, Pencil, RefreshCw, Unplug } from "lucide-react";
import { toast } from "sonner";
import { ErrorState } from "@/components/enterprise/error-state";
import { PageHeader } from "@/components/enterprise/page-header";
import { UsageBar } from "@/components/enterprise/usage-bar";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { usePanelPath } from "@/components/providers/panel-prefix-provider";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { OnlineStatus } from "@/components/users/online-status";
import { getUserDisplayStatus, getUserStatusBadgeVariant, getUserStatusLabelKey } from "@/lib/user-status";
import { UserProtocolBadges } from "@/components/users/protocol-badge";
import { UserFormDialog } from "@/components/users/user-form-dialog";
import { UnifiedExportModal } from "@/components/users/unified-export-modal";
import { UserSubscriptionDialog } from "@/components/users/user-subscription-dialog";
import { useResellerScope } from "@/hooks/use-reseller-scope";
import { useUserDetail } from "@/hooks/use-user-detail";
import { useOnlineSessionCounts } from "@/hooks/use-live-sessions";
import { useTickingNow } from "@/hooks/use-ticking-now";
import { UserConnectionsCell } from "@/components/users/user-connections-cell";
import { UserExpiryCell } from "@/components/users/user-expiry-cell";
import { parseOnlineCounts } from "@/lib/user-connections";
import { ApiError } from "@/lib/api/client";
import { nodesApi, resellersApi, sessionsApi, usersApi } from "@/lib/api/endpoints";
import { nodeDisplayName, nodesAllowedForReseller } from "@/lib/node-utils";
import { canManageResellers, canWriteUsers } from "@/lib/permissions";
import { protocolLabel } from "@/lib/protocol-labels";
import { sessionDurationSeconds } from "@/lib/session-analytics";
import { formatSpeedLimit } from "@/lib/speed-units";
import {
  actorNodesScopeKey,
  findShopByAdminId,
  ownerShopCatalog,
  shopCatalogBlocksSubmit,
  shopListStatus,
} from "@/lib/reseller-scope";
import { formValuesToUserPayload } from "@/lib/user-form-payload";
import { userSyncHint, userSyncHintIsError } from "@/lib/user-sync-hint";
import { cn, formatBytes, formatDate, formatDatePrecise, formatDuration } from "@/lib/utils";
import type { AdminSession } from "@/types/api";
import styles from "./user-detail.module.css";

function SpecField({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0 space-y-1">
      <p className="text-xs text-muted-foreground">{label}</p>
      <div data-panel-readonly-field className={styles.specValue}>{children}</div>
    </div>
  );
}

function DetailTableCell({ label, children, className }: { label: string; children: ReactNode; className?: string }) {
  return <td className={cn(styles.tableCell, className)}>
    <span className={styles.mobileLabel} aria-hidden>{label}</span>
    <div className={styles.cellValue}>{children}</div>
  </td>;
}

export function UserDetailContent({ userId }: { userId: number }) {
  const { t } = useI18n();
  const path = usePanelPath();
  const queryClient = useQueryClient();
  const canWrite = canWriteUsers(useAdminSession()?.permissions);
  const canManageShops = canManageResellers(useAdminSession()?.permissions);
  const { allowedProtocols, isReseller } = useResellerScope();
  const [disconnectingId, setDisconnectingId] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const [subOpen, setSubOpen] = useState(false);
  const overlaysPaused = editing || exportOpen || subOpen;
  const { userQuery, nodesQuery, sessionsQuery, trafficQuery, refresh, isFetching } = useUserDetail(
    userId,
    { paused: overlaysPaused },
  );
  const { data: onlineCounts } = useOnlineSessionCounts({ paused: overlaysPaused });
  const now = useTickingNow();
  const liveFromCounts = useMemo(
    () => parseOnlineCounts(onlineCounts).get(userId) ?? 0,
    [onlineCounts, userId],
  );

  const user = userQuery.data;
  const sessions = Array.isArray(sessionsQuery.data) ? sessionsQuery.data : [];
  const nodes = nodesQuery.data ?? [];
  const shopResellerQuery = useQuery({
    queryKey: ["resellers", "users-filter"],
    queryFn: resellersApi.list,
    enabled: canManageShops && Boolean(user?.reseller_id),
    staleTime: 120_000,
  });
  const shopRow = useMemo(
    () => findShopByAdminId(shopResellerQuery.data, user?.reseller_id),
    [shopResellerQuery.data, user?.reseller_id],
  );
  const shopAllowedNodeIds = shopRow?.allowed_node_ids;
  const shopName = shopRow?.username ?? null;
  const shopList = shopListStatus(shopResellerQuery);
  const shopCatalog = useMemo(
    () =>
      ownerShopCatalog({
        isReseller,
        shopAdminId: user?.reseller_id,
        listStatus: shopList,
        shop: shopRow,
      }),
    [isReseller, user?.reseller_id, shopList, shopRow],
  );
  const refetchShops = shopResellerQuery.refetch;
  const retryShopCatalog = useCallback(() => {
    void refetchShops();
  }, [refetchShops]);
  const liveSessions = Math.max(
    onlineCounts != null ? liveFromCounts : 0,
    sessions.length,
  );
  const online = liveSessions > 0;
  const loading = userQuery.isLoading && !user;
  const hint = user ? userSyncHint(user, t) : null;
  const usedBytes = trafficQuery.data?.total_bytes ?? user?.usage_bytes ?? 0;
  const limitBytes = trafficQuery.data?.limit_bytes ?? user?.data_limit_bytes ?? null;
  const protocolRows = trafficQuery.data?.by_protocol ?? [];

  const updateMutation = useMutation({
    mutationFn: ({ id, payload }: { id: number; payload: Parameters<typeof usersApi.update>[1] }) =>
      usersApi.update(id, payload),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["users"] });
      toast.success(t("users.toasts.updateSuccess"));
      setEditing(false);
    },
    onError: (err: Error) => toast.error(err instanceof ApiError ? err.message : t("common.error")),
  });

  const disconnectMutation = useMutation({
    mutationFn: (s: AdminSession) =>
      sessionsApi.disconnect(s.session_id, {
        user_id: s.user_id,
        protocol: s.protocol,
        node_id: s.node_id,
      }),
    onMutate: (s) => setDisconnectingId(s.session_id),
    onSuccess: (data, s) => {
      if (data.pending || data.message === "disconnecting") {
        toast.message(t("sessions.toasts.disconnectPending", { username: s.username }));
        return;
      }
      if (!data.accepted) {
        toast.error(t("users.detail.disconnectFailed"));
        return;
      }
      toast.success(t("users.detail.disconnected", { username: s.username }));
      void queryClient.invalidateQueries({ queryKey: ["sessions"] });
      void queryClient.invalidateQueries({ queryKey: ["users", userId] });
    },
    onError: (err) => {
      toast.error(err instanceof ApiError ? err.message : t("users.detail.disconnectFailed"));
    },
    onSettled: () => setDisconnectingId(null),
  });

  const backHref =
    canManageShops && user?.reseller_id
      ? path(`/users?reseller=${user.reseller_id}`)
      : path("/users");
  const headerActions = (
    <div className={styles.headerActions}>
      <Button asChild variant="outline" size="sm" className="shrink-0">
        <Link href={backHref}>
          <ArrowLeft className="me-2 h-4 w-4 rtl:rotate-180" />
          {t("users.detail.back")}
        </Link>
      </Button>
      <Button
        data-panel-icon-button
        type="button"
        variant="outline"
        size="sm"
        className="shrink-0"
        disabled={isFetching}
        onClick={() => void refresh()}
      >
        <RefreshCw className={cn("h-4 w-4", isFetching && "animate-spin")} />
        <span className="sr-only sm:not-sr-only sm:inline">{t("common.refresh")}</span>
      </Button>
      {user ? (
        <>
          <Button data-panel-icon-button aria-label={t("users.rowActions.export")} type="button" variant="outline" size="sm" className="shrink-0" onClick={() => setExportOpen(true)}>
            <Download className="h-4 w-4" />
            <span className="hidden sm:inline">{t("users.rowActions.export")}</span>
          </Button>
          <Button data-panel-icon-button aria-label={t("users.rowActions.subscription")} type="button" variant="outline" size="sm" className="shrink-0" onClick={() => setSubOpen(true)}>
            <Link2 className="h-4 w-4" />
            <span className="hidden sm:inline">{t("users.rowActions.subscription")}</span>
          </Button>
          {canWrite ? (
            <Button aria-label={t("common.edit")} type="button" size="sm" className="shrink-0" onClick={() => setEditing(true)}>
              <Pencil className="h-4 w-4" />
              <span className="hidden sm:inline">{t("common.edit")}</span>
            </Button>
          ) : null}
        </>
      ) : null}
    </div>
  );

  return (
    <div data-user-detail className={styles.detail}>
      <PageHeader
        title={
          <span className="inline-flex min-w-0 flex-wrap items-baseline gap-2">
            <span className={user?.username ? "user-name" : undefined}>
              {user?.username ?? (loading ? t("users.detail.loading") : t("users.detail.user"))}
            </span>
            {hint ? (
              <span className={user && userSyncHintIsError(user) ? "text-sm font-medium text-destructive" : "text-sm font-medium text-muted-foreground"}>
                {hint}
              </span>
            ) : null}
          </span>
        }
        description={
          shopName
            ? t("users.detail.descriptionShop", { name: shopName })
            : t("users.detail.description")
        }
        actions={headerActions}
      />

      {loading ? (
        <Card className="enterprise-card">
          <CardContent className="grid gap-4 py-6 sm:grid-cols-2 lg:grid-cols-3">
            {Array.from({ length: 6 }).map((_, i) => (
              <Skeleton key={i} className="h-14 w-full" />
            ))}
          </CardContent>
        </Card>
      ) : userQuery.isError && !user ? (
        <ErrorState message={t("users.detail.loadError")} onRetry={() => void userQuery.refetch()} />
      ) : user ? (
        <>
          <Card className="enterprise-card">
            <CardContent className={cn(styles.panel, "space-y-6")}>
              <div className="flex min-w-0 flex-wrap items-center gap-2">
                <OnlineStatus online={online} />
                {
                  (() => {
                    const displayStatus = getUserDisplayStatus(user);
                    return (
                      <Badge variant={getUserStatusBadgeVariant(displayStatus)}>
                        {t(getUserStatusLabelKey(displayStatus))}
                      </Badge>
                    );
                  })()
                }
                {user.owner_override && user.is_active ? (
                  <Badge variant="outline" className="font-normal" title={t("users.status.ownerOverrideHint")}>
                    {t("users.status.ownerOverride")}
                  </Badge>
                ) : null}
              </div>
              <div className={styles.specGrid}>
                <SpecField label={t("users.columns.traffic")}>
                  <UsageBar usedBytes={usedBytes} limitBytes={limitBytes} size="md" />
                </SpecField>
                <SpecField label={t("users.columns.speedLimit")}>
                  {user.speed_limit_kbps ? formatSpeedLimit(user.speed_limit_kbps) : t("common.unlimited")}
                </SpecField>
                <SpecField label={t("users.columns.maxConn")}>
                  <UserConnectionsCell
                    live={liveSessions}
                    maxConnections={user.max_connections}
                    mode={user.connection_limit_mode}
                  />
                </SpecField>
                <SpecField label={t("users.columns.expiry")}>
                  <UserExpiryCell user={user} now={now} />
                </SpecField>
                <SpecField label={t("users.columns.protocols")}>
                  <UserProtocolBadges user={user} allowedProtocols={allowedProtocols} />
                  {!user.openvpn_enabled &&
                  !user.wireguard_enabled &&
                  !user.anyconnect_enabled &&
                  !user.l2tp_ipsec_enabled ? (
                    <span className="text-muted-foreground">{t("users.detail.noProtocols")}</span>
                  ) : null}
                </SpecField>
                <SpecField label={t("users.detail.assignedNodes")}>
                  {nodesQuery.isError ? (
                    <button
                      type="button"
                      className="text-start text-sm text-destructive underline-offset-2 hover:underline"
                      onClick={() => void nodesQuery.refetch()}
                    >
                      {t("users.form.nodesLoadError")}
                    </button>
                  ) : nodesQuery.isLoading && nodes.length === 0 ? (
                    <span className="text-muted-foreground">{t("common.loading")}</span>
                  ) : nodes.length === 0 ? (
                    <span className="text-muted-foreground">{t("users.detail.noNodes")}</span>
                  ) : (
                    <div className="flex flex-wrap gap-1">
                      {nodes.map((node) => (
                        <Badge key={node.id} variant="outline" className="font-normal">
                          {nodeDisplayName(node)}
                        </Badge>
                      ))}
                    </div>
                  )}
                </SpecField>
                <SpecField label={t("users.detail.createdAt")}>{formatDate(user.created_at)}</SpecField>
                {canManageShops && shopName ? (
                  <SpecField label={t("users.detail.shop")}>
                    <Link
                      href={path(`/users?reseller=${user.reseller_id}`)}
                      className="hover:underline"
                    >
                      {shopName}
                    </Link>
                  </SpecField>
                ) : null}
                {user.note ? (
                  <SpecField label={t("users.form.internalNote")}>
                    <span className="whitespace-pre-wrap font-normal text-muted-foreground">{user.note}</span>
                  </SpecField>
                ) : null}
                {user.tags?.length ? (
                  <SpecField label={t("users.detail.tags")}>
                    <div className="flex flex-wrap gap-1">
                      {user.tags.map((tag) => (
                        <Badge key={tag} variant="secondary" className="font-normal">
                          {tag}
                        </Badge>
                      ))}
                    </div>
                  </SpecField>
                ) : null}
              </div>
            </CardContent>
          </Card>

          {protocolRows.length > 0 ? (
            <Card className="enterprise-card">
              <CardContent className={styles.panel}>
                <h2 className="text-sm font-semibold">{t("users.detail.protocolTraffic")}</h2>
                <div data-user-detail-traffic className={styles.tableRegion}>
                  <table role="table" className={styles.responsiveTable}>
                    <thead>
                      <tr className="border-b border-border text-start text-xs text-muted-foreground">
                        <th className="pb-2 pe-3">{t("users.detail.colProtocol")}</th>
                        <th className="pb-2 pe-3">{t("users.detail.rx")}</th>
                        <th className="pb-2 pe-3">{t("users.detail.tx")}</th>
                        <th className="pb-2">{t("users.detail.colTraffic")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {protocolRows.map((row) => (
                        <tr key={row.protocol} className="data-row border-b border-border/60 last:border-0">
                          <DetailTableCell label={t("users.detail.colProtocol")}>{protocolLabel(row.protocol)}</DetailTableCell>
                          <DetailTableCell label={t("users.detail.rx")} className="tabular-nums text-muted-foreground">{formatBytes(row.rx_bytes)}</DetailTableCell>
                          <DetailTableCell label={t("users.detail.tx")} className="tabular-nums text-muted-foreground">{formatBytes(row.tx_bytes)}</DetailTableCell>
                          <DetailTableCell label={t("users.detail.colTraffic")} className="tabular-nums">{formatBytes(row.total_bytes)}</DetailTableCell>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </CardContent>
            </Card>
          ) : null}

          <Card className="enterprise-card">
            <CardContent className={styles.panel}>
              <div className="flex items-baseline justify-between gap-3">
                <h2 className="text-sm font-semibold">{t("users.detail.sessionsTitle")}</h2>
                <p className="text-xs tabular-nums text-muted-foreground" dir="ltr">
                  {liveSessions}
                </p>
              </div>
              {sessionsQuery.isError ? (
                <div className="mt-3">
                  <ErrorState
                    className="py-8"
                    message={t("sessions.loadError")}
                    onRetry={() => void sessionsQuery.refetch()}
                  />
                </div>
              ) : sessions.length === 0 ? (
                <p className="mt-3 text-sm text-muted-foreground">{t("users.detail.noSessions")}</p>
              ) : (
                <div data-user-detail-sessions className={styles.tableRegion}>
                  <table role="table" className={styles.responsiveTable}>
                    <thead>
                      <tr className="border-b border-border text-start text-xs text-muted-foreground">
                        <th className="pb-2 pe-3">{t("users.detail.colNode")}</th>
                        <th className="pb-2 pe-3">{t("users.detail.colProtocol")}</th>
                        <th className="pb-2 pe-3">{t("users.detail.colClientIp")}</th>
                        <th className="pb-2 pe-3">{t("users.detail.colConnected")}</th>
                        <th className="pb-2 pe-3">{t("users.detail.colDuration")}</th>
                        <th className="pb-2 pe-3">{t("users.detail.colTraffic")}</th>
                        {canWrite ? <th className="pb-2 text-end">{t("users.detail.colActions")}</th> : null}
                      </tr>
                    </thead>
                    <tbody>
                      {sessions.map((s) => {
                        const seconds = sessionDurationSeconds(s);
                        const busy = disconnectingId === s.session_id;
                        return (
                          <tr
                            key={`${s.node_id}:${s.protocol}:${s.user_id}:${s.session_id}`}
                            data-user-detail-session={s.session_id}
                            className="data-row border-b border-border/60 last:border-0"
                          >
                            <DetailTableCell label={t("users.detail.colNode")}>{s.node_name}</DetailTableCell>
                            <DetailTableCell label={t("users.detail.colProtocol")} className="text-xs text-muted-foreground">{protocolLabel(s.protocol)}</DetailTableCell>
                            <DetailTableCell label={t("users.detail.colClientIp")} className="font-mono text-xs text-muted-foreground">
                              {s.client_ip ?? "—"}
                            </DetailTableCell>
                            <DetailTableCell label={t("users.detail.colConnected")} className="tabular-nums text-xs text-muted-foreground">
                              {formatDatePrecise(s.connected_at)}
                            </DetailTableCell>
                            <DetailTableCell label={t("users.detail.colDuration")} className="tabular-nums text-xs text-muted-foreground">
                              {seconds == null ? "—" : formatDuration(seconds)}
                            </DetailTableCell>
                            <DetailTableCell label={t("users.detail.colTraffic")} className="tabular-nums text-xs text-muted-foreground">
                              {formatBytes((s.bytes_down ?? 0) + (s.bytes_up ?? 0))}
                            </DetailTableCell>
                            {canWrite ? (
                              <DetailTableCell label={t("users.detail.colActions")} className={styles.sessionAction}>
                                <Button
                                  type="button"
                                  variant="secondary"
                                  size="sm"
                                  className={cn(styles.disconnectButton, "text-muted-foreground hover:text-destructive")}
                                  disabled={busy}
                                  title={t("users.detail.disconnectSession")}
                                  onClick={() => disconnectMutation.mutate(s)}
                                >
                                  <Unplug className={cn("me-1.5 h-3.5 w-3.5", busy && "animate-pulse")} />
                                  {busy ? "…" : t("users.detail.disconnect")}
                                </Button>
                              </DetailTableCell>
                            ) : null}
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </CardContent>
          </Card>
        </>
      ) : null}

      {user && editing ? (
        <UserFormDialog
          key={user.id}
          open
          onOpenChange={(open) => {
            if (!open) setEditing(false);
          }}
          mode="edit"
          user={user}
          nodesScopeKey={actorNodesScopeKey(isReseller, user.reseller_id, shopCatalog)}
          shopName={shopName}
          shopCatalog={shopCatalog}
          onRetryShopCatalog={retryShopCatalog}
          shopCatalogRetrying={shopResellerQuery.isFetching}
          loadNodes={
            isReseller
              ? () => resellersApi.meNodes()
              : async () => {
                  if (shopCatalogBlocksSubmit(shopCatalog)) return [];
                  return nodesAllowedForReseller(
                    await nodesApi.list({ assignable: true }),
                    shopAllowedNodeIds,
                  );
                }
          }
          loading={updateMutation.isPending}
          onSubmit={async (values) => {
            await updateMutation.mutateAsync({
              id: user.id,
              payload: formValuesToUserPayload(values, "edit", user.data_limit_bytes),
            });
          }}
        />
      ) : null}

      {user && exportOpen ? (
        <UnifiedExportModal user={user} open onOpenChange={(open) => { if (!open) setExportOpen(false); }} />
      ) : null}

      <UserSubscriptionDialog
        user={subOpen ? user ?? null : null}
        open={subOpen && user != null}
        onOpenChange={(open) => {
          if (!open) setSubOpen(false);
        }}
      />
    </div>
  );
}
