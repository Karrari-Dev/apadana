"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { getCoreRowModel, useReactTable, type ColumnDef, type RowSelectionState } from "@tanstack/react-table";
import { Link2, Layers, MoreHorizontal, PackageOpen, Pencil, Plus, Power, PowerOff, RefreshCw, Search, Trash2 } from "lucide-react";
import { toast } from "sonner";
import Link from "next/link";
import { useI18n } from "@/components/providers/i18n-provider";
import { usePanelPath } from "@/components/providers/panel-prefix-provider";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useGoUsersFilters } from "@/hooks/use-go-users-filters";
import { goUsersAddress } from "@/lib/go-users-filters";
import { useResellerScope } from "@/hooks/use-reseller-scope";
import { filterResellerProtocols, unrestrictedShopCatalog } from "@/lib/reseller-scope";
import { canWriteUsers } from "@/lib/permissions";
import { goUsersApi, goUserExpiry, goExpiryUnchanged, type GoUser } from "@/lib/api/go-users";
import { resellersApi, sessionsApi, trafficApi, usersApi } from "@/lib/api/endpoints";
import { BULK_SELECTED_MAX, bulkJobAccountedFailed, waitForBulkActionJob } from "@/lib/bulk-chunks";
import { apiFetch, ApiError } from "@/lib/api/client";
import type { GoCapabilities } from "@/lib/go-capabilities";
import { formValuesToUserPayload } from "@/lib/user-form-payload";
import { formatSpeedLimit } from "@/lib/speed-units";
import { formatUserExpiry } from "@/lib/user-expiry";
import { formatBytes, formatDate } from "@/lib/utils";
import { userSyncHint, userSyncHintIsError, usersHaveInFlightSync } from "@/lib/user-sync-hint";
import { CHART_REFRESH_MS, LIST_REFRESH_MS, LIVE_POLL_MS, USER_SYNC_POLL_MS } from "@/lib/realtime-config";
import { UserFormDialog, type UserFormValues } from "@/components/users/user-form-dialog";
import { UserSubscriptionDialog } from "@/components/users/user-subscription-dialog";
import { StatusDot } from "@/components/enterprise/status-dot";
import { UsersResponsiveList } from "@/components/users/users-responsive-list";
import { getUserDisplayStatus, getUserStatusDotVariant } from "@/lib/user-status";
import { UnifiedExportModal } from "@/components/users/unified-export-modal";
import { UserActiveToggle } from "@/components/users/user-active-toggle";
import { UserProtocolBadges } from "@/components/users/protocol-badge";
import { UsageBar } from "@/components/enterprise/usage-bar";
import { PageHeader } from "@/components/enterprise/page-header";
import { ShellHeading } from "@/components/layout/shell-heading";
import { OffsetPagination, clampPage } from "@/components/enterprise/offset-pagination";
import { ErrorState } from "@/components/enterprise/error-state";
import { BulkActionsBar } from "@/components/enterprise/bulk-actions-bar";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Checkbox } from "@/components/ui/checkbox";
import { GoUsersStatsStrip } from "@/components/users/go-users-stats-strip";
import { UsersListFilters } from "@/components/users/users-list-filters";
import { useOnlineSessionCounts } from "@/hooks/use-live-sessions";
import { UserConnectionsCell } from "@/components/users/user-connections-cell";
import { TrafficProtocolPanel } from "@/components/traffic/traffic-protocol-panel";
import { actorCacheKey, currentActorCacheKey } from "@/lib/auth/query-cache";
import { parseOnlineCounts } from "@/lib/user-connections";
import { parseCsvFilter, USER_STATUS_FILTERS, USER_PROTOCOL_FILTERS } from "@/lib/users-list-filters";
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription } from "@/components/ui/dialog";
import { DropdownMenu, DropdownMenuTrigger, DropdownMenuContent, DropdownMenuItem } from "@/components/ui/dropdown-menu";
import { BulkOperationsDialog } from "@/components/users/bulk-operations-dialog";
import type { AdminSession, Node, User } from "@/types/api";
import styles from "./users.module.css";
import shellStyles from "@/components/layout/panel-shell.module.css";

const GO_CATALOG = { pending: false, failed: false, allowedProtocols: ["wireguard", "openvpn", "anyconnect", "l2tp"] };
const ADMIN_PROTOCOLS = ["wireguard", "openvpn", "anyconnect", "l2tp"];
const PAGE_SIZE = 50;

function goListPoll(items: GoUser[] | undefined): number | false {
  return items == null ? false : usersHaveInFlightSync(items) ? USER_SYNC_POLL_MS : LIST_REFRESH_MS;
}

function canRotateWireGuard(user: GoUser) {
  return Boolean(user.wireguard_enabled && (user.wireguard_sync?.some((item) => item.node_id === 1 && item.state === "configured") || user.node_ids.some((id) => id > 1)));
}

export async function runWireGuardPeerActions(
  nodes: number[],
  submit: (nodeID: number) => Promise<unknown>,
  onAccepted: (nodeID: number) => void,
) {
  const accepted: number[] = [];
  const failed: { nodeID: number; error: unknown }[] = [];
  for (const nodeID of nodes) {
    try {
      await submit(nodeID);
    } catch (error) {
      failed.push({ nodeID, error });
      continue;
    }
    accepted.push(nodeID);
    onAccepted(nodeID);
  }
  return { accepted, failed };
}

export function GoUserSessions({ sessions, loading, error, reload }: {
  sessions: AdminSession[];
  loading: boolean;
  error: Error | null | undefined;
  reload: () => Promise<unknown>;
}) {
  const { t } = useI18n();
  const active = useRef(new Set<string>());
  const [pending, setPending] = useState<ReadonlySet<string>>(new Set());

  async function disconnect(row: AdminSession, key: string) {
    if (active.current.has(key)) return;
    active.current.add(key);
    setPending(new Set(active.current));
    try {
      const result = await sessionsApi.disconnect(row.session_id, {
        user_id: row.user_id, protocol: row.protocol, node_id: row.node_id,
      });
      if (result.pending || result.accepted) {
        toast.message(t("sessions.toasts.disconnectPending", { username: row.username }));
        await reload();
      } else {
        toast.error(t("sessions.toasts.disconnectFailedNamed", { username: row.username }));
      }
    } catch (failure) {
      toast.error(failure instanceof Error ? failure.message : t("sessions.toasts.disconnectError"));
    } finally {
      active.current.delete(key);
      setPending(new Set(active.current));
    }
  }

  return <Card className="enterprise-card"><CardContent className="space-y-2 pt-4">
    {error ? <ErrorState message={error.message} onRetry={() => void reload()} /> : loading ? <p role="status">{t("common.loading")}</p> : sessions.length ? sessions.map((row) => {
      const key = `${row.node_id}:${row.protocol}:${row.user_id}:${row.session_id}`;
      const busy = pending.has(key);
      return <div key={key} className="flex items-center justify-between gap-3 text-sm">
        <span>{row.protocol} · {row.node_name}</span>
        <Button type="button" variant="outline" size="sm" disabled={busy} aria-busy={busy} onClick={() => void disconnect(row, key)}>
          {busy ? t("sessions.toasts.disconnectPending", { username: row.username }) : t("sessions.disconnect")}
        </Button>
      </div>;
    }) : <p className="text-sm text-muted-foreground">{t("sessions.noSessions")}</p>}
  </CardContent></Card>;
}
export function GoUsersPage({ userID }: { userID?: number }) {
  const { t } = useI18n();
  const path = usePanelPath();
  const queryClient = useQueryClient();
  const session = useAdminSession();
  const isReseller = session?.role === "reseller";
  const actor = session ? actorCacheKey(session) : currentActorCacheKey();
  const resellerScope = useResellerScope();
  const canWrite = canWriteUsers(session?.permissions);
  const isAdmin = session?.role === "admin";
  const isAdminList = isAdmin && !userID;
  const { filters, patch, search, setSearch } = useGoUsersFilters(isAdmin);
  const { username: query, status, online } = filters;
  const [selected, setSelected] = useState<RowSelectionState>({});
  const [form, setForm] = useState<GoUser | "create" | null>(null);
  const [exportUser, setExportUser] = useState<GoUser | null>(null);
  const [deleteUser, setDeleteUser] = useState<GoUser | null>(null);
  const [resetUser, setResetUser] = useState<GoUser | null>(null);
  const resetInFlight = useRef(false);
  const [peerAction, setPeerAction] = useState<{ user: GoUser; kind: "rekey" | "retry" } | null>(null);
  const [bulk, setBulk] = useState(false);
  const [bulkTab, setBulkTab] = useState<"create" | "modify">("create");
  const [bulkDeleteOpen, setBulkDeleteOpen] = useState(false);
  const [bulkResetOpen, setBulkResetOpen] = useState(false);
  const [subUser, setSubUser] = useState<GoUser | null>(null);
  const [busy, setBusy] = useState(false);
  const cap = useQuery({ queryKey: ["go-capabilities"], queryFn: () => apiFetch<GoCapabilities>("/capabilities"), staleTime: 60_000, retry: false });
  const resellers = useQuery({
    queryKey: ["resellers", actor],
    queryFn: () => resellersApi.list(),
    enabled: isAdminList,
    staleTime: 60_000,
  });
  const invalidOwner = isAdminList && filters.owner !== "mine" && filters.owner !== "all" &&
    resellers.data != null && !resellers.data.some((r) => String(r.id) === filters.owner);
  const protocol = isReseller && resellerScope.scopeReady
    ? filterResellerProtocols(parseCsvFilter(filters.protocol, USER_PROTOCOL_FILTERS), resellerScope.allowedProtocols).join(",") || "all"
    : filters.protocol;
  const invalidProtocol = protocol !== filters.protocol;
  const page = invalidOwner || invalidProtocol ? 1 : filters.page;
  const ownerFilter = isAdminList ? (invalidOwner ? "mine" : filters.owner) : undefined;
  const listAddress = { ...filters, owner: invalidOwner ? "mine" : filters.owner, protocol, page };

  useEffect(() => {
    if (userID || (!invalidOwner && !invalidProtocol)) return;
    patch({ ...(invalidOwner ? { owner: "mine" } : {}), ...(invalidProtocol ? { protocol } : {}) });
    if (invalidOwner) toast.warning(t("users.filters.resellerUnavailable"));
  }, [invalidOwner, invalidProtocol, patch, protocol, t, userID]);

  useEffect(() => {
    setSelected({});
  }, [page, query, status, protocol, ownerFilter, online, actor, userID]);

  const ownerOptions = isAdminList ? [
    { value: "mine", label: t("users.filters.myUsers") },
    { value: "all", label: t("users.filters.allUsers") },
    ...(resellers.data ?? []).map((r) => ({ value: String(r.id), label: r.username })),
  ] : [];
  const statsKey = ["go-users-stats", actor, ownerFilter] as const;
  const stats = useQuery({
    queryKey: statsKey,
    queryFn: () => goUsersApi.stats(ownerFilter),
    enabled: !userID && !!session,
    staleTime: LIST_REFRESH_MS,
    refetchOnMount: true,
    refetchInterval: LIST_REFRESH_MS,
    refetchIntervalInBackground: false,
  });
  const list = useQuery({
    queryKey: ["go-users", userID ?? "list", page, query, status, protocol, ownerFilter, actor, online],
    enabled: !!session,
    queryFn: async () => userID ? { items: [await goUsersApi.get(userID)], total_count: 1 } : goUsersApi.list({ limit: PAGE_SIZE, offset: (page - 1) * PAGE_SIZE, username: query, status, protocol, owner: ownerFilter, online }),
    staleTime: LIST_REFRESH_MS,
    refetchOnMount: true,
    refetchInterval: (current) => form || exportUser || deleteUser || resetUser || peerAction || subUser || bulk ? false : goListPoll(current.state.data?.items),
    refetchIntervalInBackground: false,
  });
  const users = useMemo(() => list.data?.items ?? [], [list.data]);
  const listTotal = list.data?.total_count;
  useEffect(() => {
    if (userID || listTotal == null || list.isFetching) return;
    const next = clampPage(page, listTotal, PAGE_SIZE);
    if (next !== page) {
      patch({ page: next });
    }
  }, [userID, listTotal, list.isFetching, page, patch]);
  const overlaysPaused = Boolean(form || exportUser || deleteUser || resetUser || peerAction || subUser || bulk);
  const trafficQuery = useQuery({
    queryKey: ["traffic", "user", userID, actor],
    enabled: Boolean(userID),
    queryFn: () => trafficApi.userReport(userID!),
    staleTime: CHART_REFRESH_MS,
    refetchOnMount: true,
    refetchInterval: userID && !overlaysPaused ? CHART_REFRESH_MS : false,
    refetchIntervalInBackground: false,
  });
  const userSessions = useQuery({
    queryKey: ["go-user-sessions", userID, actor],
    enabled: Boolean(userID),
    queryFn: () => sessionsApi.list({ user_id: userID, active_only: true, limit: 20 }),
    staleTime: LIVE_POLL_MS,
    refetchOnMount: true,
    refetchInterval: userID && !overlaysPaused ? LIVE_POLL_MS : false,
    refetchIntervalInBackground: false,
  });
  const unattributed = (trafficQuery.data?.unattributed_rx_bytes ?? 0) + (trafficQuery.data?.unattributed_tx_bytes ?? 0);
  const onlineQuery = useOnlineSessionCounts({ paused: overlaysPaused });
  const liveByUserId = useMemo(() => parseOnlineCounts(onlineQuery.data), [onlineQuery.data]);
  const onlineKnown = onlineQuery.data != null && !onlineQuery.isError;
  const onlineIds = useMemo(() => new Set(liveByUserId.keys()), [liveByUserId]);
  const byID = new Map(users.map((u) => [u.id, u]));
  const selectedIds = useMemo(() => Object.entries(selected).filter(([, on]) => on).map(([id]) => Number(id)).filter((id) => Number.isInteger(id) && id > 0), [selected]);
  const selectedOverLimit = selectedIds.length > BULK_SELECTED_MAX;
  async function runSelected(action: "enable" | "disable" | "reset_traffic" | "delete") {
    if (busy || selectedIds.length < 1 || selectedOverLimit) return;
    setBusy(true);
    try {
      const started = await usersApi.bulkAction({ action, scope: "selected", user_ids: selectedIds });
      const result = await waitForBulkActionJob(started.job_id, started.target_count, t("users.bulkDialog.progressApplying"), (jobId) => usersApi.bulkActionJobStatus(jobId), () => undefined);
      const failed = bulkJobAccountedFailed(result);
      toast.success(failed > 0 ? t("users.bulkDialog.updatedPartial", { processed: result.processed_count, failed }) : t("users.bulkDialog.updatedCount", { count: result.processed_count }));
      const notes = result.warnings ?? [];
      if (notes.length > 0) toast.message(t("users.toasts.note"), { description: notes.slice(0, 2).join("\n") });
      setSelected({});
      setBulkDeleteOpen(false);
      setBulkResetOpen(false);
      await refresh();
    } catch (error) {
      toast.error(error instanceof Error ? error.message : t("errors.requestFailed"));
    } finally {
      setBusy(false);
    }
  }
  function openBulk(tab: "create" | "modify") {
    setBulkTab(tab);
    setBulk(true);
  }
  async function refresh() {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ["go-users"] }),
      queryClient.invalidateQueries({ queryKey: statsKey }),
      queryClient.invalidateQueries({ queryKey: ["sessions", "online-counts"] }),
      ...(userID ? [trafficQuery.refetch(), userSessions.refetch()] : []),
    ]);
    if (isReseller) await queryClient.invalidateQueries({ queryKey: ["reseller-me"] });
  }
  function cacheUpdatedUser(updated: GoUser) {
    queryClient.setQueriesData<{ items?: GoUser[] }>({ queryKey: ["go-users"] }, (current) => {
      if (!current?.items) return current;
      const items = current.items.map((item) => {
        if (item.id !== updated.id || item.revision > updated.revision) return item;
        if (item.revision === updated.revision && item.location_sync === "done" && updated.location_sync === "wait") return item;
        return updated;
      });
      return { ...current, items };
    });
  }
  async function change(user: GoUser, active: boolean) {
    setBusy(true);
    try {
      let next = user;
      try {
        next = await goUsersApi.update(user, { is_active: active });
      } catch (error) {
        if (!(error instanceof ApiError) || error.status !== 409) throw error;
        const fresh = await goUsersApi.get(user.id);
        next = fresh.is_active === active ? fresh : await goUsersApi.update(fresh, { is_active: active });
      }
      cacheUpdatedUser(next);
      toast.success(t("go.accepted"));
      await refresh();
    }
    catch (error) { toast.error(error instanceof ApiError ? error.message : error instanceof Error ? error.message : t("errors.requestFailed")); }
    finally { setBusy(false); }
  }
  async function confirmTrafficReset() {
    if (!resetUser || busy || resetInFlight.current) return;
    resetInFlight.current = true;
    setBusy(true);
    try {
      const updated = await goUsersApi.reset(resetUser);
      setForm((current) => current && current !== "create" && current.id === updated.id && current.revision === resetUser.revision
        ? { ...current, revision: updated.revision }
        : current);
      setResetUser(null);
      toast.success(t("users.toasts.resetTrafficSuccess"));
      await refresh();
    } catch (error) {
      toast.error(error instanceof Error ? error.message : t("errors.requestFailed"));
    } finally {
      resetInFlight.current = false;
      setBusy(false);
    }
  }
  async function submit(values: UserFormValues) {
    if (!form || !cap.data) return;
    setBusy(true);
    try {
      const payload = formValuesToUserPayload(values, form === "create" ? "create" : "edit", form === "create" ? undefined : form.data_limit_bytes, false);
      if (form === "create") await goUsersApi.create({ ...payload, username: values.username });
      else {
        if (goExpiryUnchanged(form, payload)) {
          delete (payload as Partial<typeof payload>).expiry_type;
          delete (payload as Partial<typeof payload>).expiry_days;
          delete (payload as Partial<typeof payload>).expiry_date;
        }
        cacheUpdatedUser(await goUsersApi.update(form, payload));
      }
      setForm(null); toast.success(t("go.accepted")); await refresh();
    } catch (error) { toast.error(error instanceof Error ? error.message : t("errors.requestFailed")); throw error; }
    finally { setBusy(false); }
  }
  const columns: ColumnDef<User>[] = [
    { id: "select", header: ({ table }) => <Checkbox aria-label={t("users.columns.selectAll")} checked={table.getIsAllPageRowsSelected()} onCheckedChange={(v) => table.toggleAllPageRowsSelected(Boolean(v))} />, cell: ({ row }) => <Checkbox aria-label={t("users.columns.selectRow")} checked={row.getIsSelected()} onCheckedChange={(v) => row.toggleSelected(Boolean(v))} /> },
    { id: "username", cell: ({ row }) => {
      const hint = userSyncHint(row.original, t);
      const error = userSyncHintIsError(row.original);
      const reseller = ownerFilter === "all" ? (row.original as GoUser).reseller_owner : undefined;
      const name = <a className="user-name font-medium" href={path(goUsersAddress(`/users/${row.original.id}`, listAddress))} title={row.original.username}>{row.original.username}</a>;
      const indicator = hint ? <span className={error ? "text-xs text-destructive" : "text-xs text-muted-foreground"}>{hint}</span> : null;
      if (!reseller) return <span className="inline-flex min-w-0 flex-wrap items-baseline gap-1.5">{name}{indicator}</span>;
      const ownerLabel = `${t("users.filters.reseller")}: ${reseller}`;
      return <span className={styles.ownedName}>
        <span className={styles.ownedNameLine}>{name}{indicator}</span>
        <span className={styles.ownerLabel} data-user-owner title={ownerLabel}>{ownerLabel}</span>
      </span>;
    } },
    { id: "statusDot", cell: ({ row }) => <StatusDot variant={getUserStatusDotVariant(getUserDisplayStatus(row.original))} /> },
    { id: "protocols", cell: ({ row }) => <UserProtocolBadges user={row.original} /> },
    { id: "usage", cell: ({ row }) => (
      <UsageBar
        usedBytes={userID ? trafficQuery.data?.total_bytes ?? null : row.original.usage_bytes}
        limitBytes={userID && trafficQuery.data ? trafficQuery.data.limit_bytes : row.original.data_limit_bytes}
      />
    ) },
    { id: "speed", cell: ({ row }) => <span dir="ltr">{formatSpeedLimit(row.original.speed_limit_kbps)}</span> },
    { id: "expiry", cell: ({ row }) => {
      const expiry = goUserExpiry(row.original as GoUser);
      if (expiry.state === "unknown") return <span title={t("go.unknown")}>—</span>;
      if (expiry.state === "unlimited") return <span>∞</span>;
      if (expiry.state === "waiting_first_use") return <span title={t("go.firstUseUnknown")}>{t("users.detail.firstConnectExpiry", { days: row.original.expiry_days ?? "—" })}</span>;
      return <span title={formatDate(expiry.effectiveExpiresAt)}>{formatUserExpiry({ ...row.original, expiry_date: expiry.effectiveExpiresAt, expiry_on_first_connect: false }, t)}</span>;
    } },
    { id: "connections", cell: ({ row }) => (
      <UserConnectionsCell
        live={onlineKnown ? liveByUserId.get(row.original.id) ?? 0 : null}
        maxConnections={row.original.max_connections}
        mode={row.original.connection_limit_mode}
      />
    ) },
    { id: "active", cell: ({ row }) => <UserActiveToggle active={row.original.is_active} disabled={busy || !canWrite} onToggle={(v) => void change(byID.get(row.original.id)!, v)} /> },
    { id: "actions", cell: ({ row }) => <div data-user-compact-actions><Button size="icon" variant="secondary" aria-label={t("users.export")} onClick={() => setExportUser(byID.get(row.original.id)!)}><PackageOpen className="h-4 w-4" /></Button>{canWrite ? <Button size="icon" variant="secondary" aria-label={t("common.edit")} onClick={() => setForm(byID.get(row.original.id)!)}><Pencil className="h-4 w-4" /></Button> : null}<DropdownMenu><DropdownMenuTrigger asChild><Button size="icon" variant="secondary" aria-label={t("users.rowActions.more")}><MoreHorizontal className="h-4 w-4" /></Button></DropdownMenuTrigger><DropdownMenuContent className={`apd-neo-tokens ${shellStyles.dialog} ${styles.rowMenu}`} align="end"><DropdownMenuItem onSelect={() => setExportUser(byID.get(row.original.id)!)}><PackageOpen className="h-4 w-4" />{t("users.export")}</DropdownMenuItem><DropdownMenuItem onSelect={() => setSubUser(byID.get(row.original.id)!)}><Link2 className="h-4 w-4" />{t("users.rowActions.subscriptionLink")}</DropdownMenuItem>{canWrite && !isReseller ? <DropdownMenuItem disabled={!row.original.is_active || !canRotateWireGuard(row.original as GoUser)} onSelect={() => setPeerAction({ user: byID.get(row.original.id)!, kind: "rekey" })}><RefreshCw className="h-4 w-4" />{t("go.rekey")}</DropdownMenuItem> : null}{canWrite && !isReseller && (row.original as GoUser).wireguard_sync?.some((s) => s.node_id === 1 && s.state === "create_failed") ? <DropdownMenuItem disabled={busy} onSelect={() => setPeerAction({ user: byID.get(row.original.id)!, kind: "retry" })}><RefreshCw className="h-4 w-4" />{t("go.retryCreation")}</DropdownMenuItem> : null}{canWrite ? <DropdownMenuItem disabled={busy} onSelect={() => setResetUser(byID.get(row.original.id)!)}><RefreshCw className="h-4 w-4" />{t("users.resetTraffic")}</DropdownMenuItem> : null}{canWrite ? <DropdownMenuItem className="text-destructive" onSelect={() => setDeleteUser(byID.get(row.original.id)!)}><Trash2 className="h-4 w-4" />{t("common.delete")}</DropdownMenuItem> : null}</DropdownMenuContent></DropdownMenu></div> },
  ];
  const assignableNodes = useMemo<Node[]>(() => (cap.data?.nodes ?? []).map((node) => ({
    id: node.id, name: node.name, display_name: node.name, is_panel_host: node.is_main, region: "", public_endpoint: "", agent_endpoint: "", status: "online", hmac_key_id: "", last_heartbeat_at: null, created_at: "", updated_at: "",
  })), [cap.data]);
  const table = useReactTable({ data: users, columns, getCoreRowModel: getCoreRowModel(), getRowId: (u) => String(u.id), state: { rowSelection: selected }, onRowSelectionChange: setSelected });
  return <div className={`${styles.users} page-stack space-y-6`}>
    <ShellHeading><PageHeader title={userID ? users[0]?.username ?? t("users.title") : t("users.title")} description={t("users.description")} /></ShellHeading>
    {userID ? <Link href={path(goUsersAddress("/users", listAddress))} className="text-accent-text">← {t("common.back")}</Link> : null}
    <BulkActionsBar className={styles.selectionBar} count={canWrite ? selectedIds.length : 0} onClear={() => setSelected({})} hint={selectedOverLimit ? t("users.bulkSelectedLimit", { max: BULK_SELECTED_MAX }) : selectedIds.length > 0 ? t("users.bulkQuickLimitHint", { max: BULK_SELECTED_MAX }) : undefined} actions={canWrite ? [
      { id: "more", label: t("users.bulkMore"), icon: Layers, onClick: () => openBulk("modify"), disabled: selectedOverLimit || busy },
      { id: "enable", label: t("users.enable"), icon: Power, onClick: () => void runSelected("enable"), disabled: selectedOverLimit || busy },
      { id: "disable", label: t("users.disable"), icon: PowerOff, onClick: () => void runSelected("disable"), disabled: selectedOverLimit || busy },
      { id: "delete", label: t("common.delete"), icon: Trash2, destructive: true, onClick: () => setBulkDeleteOpen(true), disabled: selectedOverLimit || busy },
      { id: "reset", label: t("users.resetTraffic"), icon: RefreshCw, onClick: () => setBulkResetOpen(true), disabled: selectedOverLimit || busy },
    ] : []} />
    <Card className="enterprise-card overflow-hidden"><CardContent data-users-list-content className="space-y-4 px-3 pt-4 sm:px-6 sm:pt-6">
      {!userID ? <GoUsersStatsStrip stats={stats.data} /> : null}
      <div data-users-toolbar className="flex min-w-0 flex-wrap items-center gap-2">
        {!userID ? <><div data-users-search className="relative min-w-[min(100%,16rem)] flex-1"><Search className="absolute start-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" /><Input className="ps-9" value={search} onChange={(e) => setSearch(e.target.value)} placeholder={t("users.searchPlaceholder")} aria-label={t("users.searchPlaceholder")} /></div><UsersListFilters goBuild statuses={parseCsvFilter(status, USER_STATUS_FILTERS)} protocols={parseCsvFilter(protocol, USER_PROTOCOL_FILTERS)} online={online ? "yes" : "all"} reseller={ownerFilter ?? "mine"} isReseller={isReseller} allowedProtocols={isReseller ? resellerScope.allowedProtocols : ADMIN_PROTOCOLS} resellerOptions={ownerOptions} onChange={(v) => { patch({ ...(v.status !== undefined ? { status: v.status ?? "all" } : {}), ...(v.online !== undefined ? { online: v.online === "yes" } : {}), ...(v.protocol !== undefined ? { protocol: v.protocol ?? "all" } : {}), ...(v.reseller !== undefined && isAdminList ? { owner: v.reseller ?? "mine" } : {}) }); }} /></> : null}
        <div className={styles.pageActions}><Button size="icon" variant="secondary" disabled={list.isFetching} onClick={() => void refresh()} aria-label={t("common.refresh")}><RefreshCw className="h-4 w-4" /></Button>{canWrite ? <Button variant="secondary" size="icon" aria-label={t("users.bulk")} onClick={() => openBulk("create")}><Layers className="h-4 w-4" /></Button> : null}{canWrite ? <Button data-panel-primary-emphasis onClick={() => setForm("create")} disabled={!cap.data}><Plus className="h-4 w-4" />{t("users.createUser")}</Button> : null}</div>
      </div>
      {cap.isError ? <ErrorState message={cap.error.message} onRetry={() => void cap.refetch()} /> : null}
      {list.isError ? <ErrorState message={list.error.message} onRetry={() => void list.refetch()} /> : list.isPending ? <p role="status">{t("common.loading")}</p> : users.length ? <UsersResponsiveList table={table} onlineUserIds={onlineIds} onlineKnown={onlineKnown} /> : <p className="py-12 text-center text-muted-foreground">{t("users.noUsersTitle")}</p>}
      {!userID ? <OffsetPagination page={page} pageSize={PAGE_SIZE} totalCount={list.data?.total_count ?? 0} disabled={list.isFetching} onPageChange={(n) => patch({ page: n })} /> : null}
    </CardContent></Card>
    {userID ? (
      <Card className="enterprise-card">
        <CardContent data-user-detail-traffic className="space-y-4 pt-4">
          <h2 className="text-sm font-semibold">{t("users.detail.protocolTraffic")}</h2>
          {trafficQuery.isError && !trafficQuery.data ? (
            <ErrorState message={trafficQuery.error.message} onRetry={() => void trafficQuery.refetch()} />
          ) : trafficQuery.data ? (
            <>
              <div className="flex flex-wrap gap-3 text-sm tabular-nums">
                <span>{t("users.detail.colTraffic")}: {formatBytes(trafficQuery.data.total_bytes)}</span>
                <span>{t("users.detail.rx")}: {formatBytes(trafficQuery.data.rx_total_bytes)}</span>
                <span>{t("users.detail.tx")}: {formatBytes(trafficQuery.data.tx_total_bytes)}</span>
              </div>
              <TrafficProtocolPanel items={trafficQuery.data.by_protocol.filter((row) => row.total_bytes > 0)} />
              {unattributed > 0 ? <p className="text-xs text-muted-foreground">{t("traffic.unattributed", { bytes: formatBytes(unattributed) })}</p> : null}
            </>
          ) : <p role="status">{t("common.loading")}</p>}
        </CardContent>
      </Card>
    ) : null}
    {userID ? <GoUserSessions sessions={userSessions.data ?? []} loading={userSessions.isPending} error={userSessions.error} reload={userSessions.refetch} /> : null}
    {userID && users[0] ? <Card className="enterprise-card"><CardContent className="space-y-4 pt-4"><p className="font-medium">{t("go.status")}</p>{users[0].wireguard_sync?.filter((s) => s.state !== "configured").map((s, index) => <p key={`${s.node_id}-${s.generation}-${index}`} className="text-sm">{s.state} · {s.generation} · {s.acknowledged_at ? formatDate(s.acknowledged_at) : t("go.unknown")}</p>)}<div className={styles.formPanel}><p>{t("go.usageTime")}: {users[0].wireguard_usage?.accounted_at ? formatDate(users[0].wireguard_usage.accounted_at) : t("go.unknown")}</p></div></CardContent></Card> : null}
    {form && cap.data ? <UserFormDialog open onOpenChange={(v) => { if (!v && !busy) setForm(null); }} mode={form === "create" ? "create" : "edit"} user={form === "create" ? undefined : form} shopCatalog={isReseller ? unrestrictedShopCatalog() : GO_CATALOG} goCapabilities={{ managedPolicies: cap.data.managed_policies }} onSubmit={submit} loading={busy} onResetTraffic={form === "create" ? undefined : async () => { if (!busy && !resetInFlight.current) setResetUser(form); }} /> : null}
    {exportUser ? <UnifiedExportModal user={exportUser} open onOpenChange={(v) => { if (!v) setExportUser(null); }} /> : null}
    <Dialog open={Boolean(resetUser)} onOpenChange={(v) => { if (!v && !busy) setResetUser(null); }}><DialogContent initialFocus="content" className={`apd-neo-tokens ${shellStyles.dialog} ${styles.dialog}`}><DialogHeader className={styles.dialogHeader}><DialogTitle>{t("users.dialogs.resetTrafficTitle", { username: resetUser?.username ?? "" })}</DialogTitle><DialogDescription>{t("users.dialogs.resetTrafficDesc")}</DialogDescription></DialogHeader><div className={styles.dialogFooter}><Button variant="outline" disabled={busy} onClick={() => setResetUser(null)}>{t("common.cancel")}</Button><Button disabled={busy} onClick={() => void confirmTrafficReset()}>{busy ? t("users.dialogs.resetting") : t("users.resetTraffic")}</Button></div></DialogContent></Dialog>
    <Dialog open={Boolean(deleteUser)} onOpenChange={(v) => { if (!v && !busy) setDeleteUser(null); }}><DialogContent initialFocus="content" className={`apd-neo-tokens ${shellStyles.dialog} ${styles.dialog}`}><DialogHeader className={styles.dialogHeader}><DialogTitle>{t("common.delete")} — {deleteUser?.username}</DialogTitle><DialogDescription>{t("users.rowActions.deletePermanent")}</DialogDescription></DialogHeader><div className={styles.dialogFooter}><Button variant="outline" disabled={busy} onClick={() => setDeleteUser(null)}>{t("common.cancel")}</Button><Button variant="destructive" disabled={busy} onClick={async () => { if (!deleteUser) return; setBusy(true); try { await goUsersApi.delete(deleteUser); setDeleteUser(null); setSelected({}); toast.success(t("go.accepted")); await refresh(); } catch (e) { toast.error(e instanceof Error ? e.message : t("errors.requestFailed")); } finally { setBusy(false); } }}>{t("common.delete")}</Button></div></DialogContent></Dialog>
    <Dialog open={Boolean(peerAction)} onOpenChange={(v) => { if (!v && !busy) setPeerAction(null); }}><DialogContent initialFocus="content" className={`apd-neo-tokens ${shellStyles.dialog} ${styles.dialog}`}><DialogHeader className={styles.dialogHeader}><DialogTitle>{t(peerAction?.kind === "retry" ? "go.retryCreation" : "go.rekey")} — {peerAction?.user.username}</DialogTitle><DialogDescription>{t(peerAction?.kind === "retry" ? "go.retryCreationWarning" : "go.rekeyWarning")}</DialogDescription></DialogHeader><div className={styles.dialogFooter}><Button variant="outline" disabled={busy} onClick={() => setPeerAction(null)}>{t("common.cancel")}</Button><Button disabled={busy} onClick={async () => {
      if (!peerAction) return;
      const { user, kind } = peerAction;
      const binding = user.wireguard_sync?.find((s) => s.node_id === 1 && s.state === (kind === "retry" ? "create_failed" : "configured"));
      const remote = kind === "rekey" ? user.node_ids.filter((id) => id > 1) : [];
      if (!binding && remote.length === 0) return;
      setBusy(true);
      try {
        const nodes = binding ? [binding.node_id, ...remote] : remote;
        const { accepted, failed } = await runWireGuardPeerActions(nodes, (nodeID) =>
          binding?.node_id === nodeID
            ? goUsersApi[kind](user, nodeID, binding.generation, binding.desired_revision)
            : goUsersApi.rekey(user, nodeID, 1, 1),
          () => queryClient.removeQueries({ queryKey: ["users", user.id, "export"] }),
        );
        const label = (id: number) => assignableNodes.find((node) => node.id === id)?.name || `#${id}`;
        if (accepted.length) {
          setPeerAction(null);
          toast.success(failed.length ? `${t("go.accepted")}: ${accepted.map(label).join(", ")}` : t("go.accepted"));
        }
        if (failed.length) {
          toast.error(failed.map(({ nodeID, error }) => `${label(nodeID)}: ${error instanceof Error ? error.message : t("errors.requestFailed")}`).join("; "));
        }
        if (accepted.length) await refresh();
      } catch (e) { toast.error(e instanceof Error ? e.message : t("errors.requestFailed")); }
      finally { setBusy(false); }
    }}>{t(peerAction?.kind === "retry" ? "go.retryCreation" : "go.rekey")}</Button></div></DialogContent></Dialog>
    {subUser ? <UserSubscriptionDialog user={subUser} open onOpenChange={(open) => { if (!open) setSubUser(null); }} /> : null}
    <Dialog open={bulkDeleteOpen} onOpenChange={(open) => { if (!busy) setBulkDeleteOpen(open); }}><DialogContent initialFocus="content" className={`apd-neo-tokens ${shellStyles.dialog} ${styles.dialog}`}><DialogHeader className={styles.dialogHeader}><DialogTitle>{t("users.dialogs.bulkDeleteTitle", { count: selectedIds.length })}</DialogTitle><DialogDescription>{t("users.dialogs.bulkDeleteDesc")}</DialogDescription></DialogHeader><div className={styles.dialogFooter}><Button variant="outline" disabled={busy} onClick={() => setBulkDeleteOpen(false)}>{t("common.cancel")}</Button><Button variant="destructive" disabled={busy} onClick={() => void runSelected("delete")}>{busy ? t("users.dialogs.deleting") : t("users.dialogs.deleteConfirm")}</Button></div></DialogContent></Dialog>
    <Dialog open={bulkResetOpen} onOpenChange={(open) => { if (!busy) setBulkResetOpen(open); }}><DialogContent initialFocus="content" className={`apd-neo-tokens ${shellStyles.dialog} ${styles.dialog}`}><DialogHeader className={styles.dialogHeader}><DialogTitle>{t("users.dialogs.bulkResetTitle", { count: selectedIds.length })}</DialogTitle><DialogDescription>{t("users.dialogs.bulkResetDesc")}</DialogDescription></DialogHeader><div className={styles.dialogFooter}><Button variant="outline" disabled={busy} onClick={() => setBulkResetOpen(false)}>{t("common.cancel")}</Button><Button disabled={busy} onClick={() => void runSelected("reset_traffic")}>{busy ? t("users.dialogs.resetting") : t("users.resetTraffic")}</Button></div></DialogContent></Dialog>
    {bulk ? <BulkOperationsDialog open initialTab={bulkTab} assignableNodes={assignableNodes} assignableNodesReady={!cap.isLoading} selectedUserIds={selectedIds} onOpenChange={setBulk} onComplete={() => { setSelected({}); void refresh(); }} shopCatalog={isReseller ? unrestrictedShopCatalog() : GO_CATALOG} /> : null}
  </div>;
}
