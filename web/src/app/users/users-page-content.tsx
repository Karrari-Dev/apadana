"use client";

import { ApiError } from "@/lib/api/client";
import { useCallback, useEffect, useMemo, useState } from "react";
import dynamic from "next/dynamic";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  getCoreRowModel,
  getSortedRowModel,
  useReactTable,
  type ColumnDef,
  type RowSelectionState,
  type SortingState,
} from "@tanstack/react-table";
import {
  Plus,
  RefreshCw,
  Search,
  Trash2,
  Power,
  PowerOff,
  Users as UsersIcon,
  Layers,
} from "lucide-react";
import { toast } from "sonner";
import { UserRowActions } from "@/components/users/user-row-actions";
import { UserActiveToggle } from "@/components/users/user-active-toggle";
import { OnlineStatus } from "@/components/users/online-status";
import { BulkActionsBar } from "@/components/enterprise/bulk-actions-bar";
import { EmptyState } from "@/components/enterprise/empty-state";
import { ErrorState } from "@/components/enterprise/error-state";
import { OffsetPagination } from "@/components/enterprise/offset-pagination";
import { PageHeader } from "@/components/enterprise/page-header";
import { RealtimeIndicator } from "@/components/enterprise/realtime-indicator";
import { StatusDot } from "@/components/enterprise/status-dot";
import { TableSkeleton } from "@/components/enterprise/table-skeleton";
import { UsageBar } from "@/components/enterprise/usage-bar";
import { UserProtocolBadges } from "@/components/users/protocol-badge";
import { usePanelPath, usePanelRouter } from "@/components/providers/panel-prefix-provider";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { useUsersList } from "@/hooks/use-users-list";
import { useOnlineSessionCounts } from "@/hooks/use-live-sessions";
import { useTickingNow } from "@/hooks/use-ticking-now";
import { useDebouncedUrlParam } from "@/hooks/use-debounced-url-param";
import { nodesApi, resellersApi, trafficApi, usersApi } from "@/lib/api/endpoints";
import { BULK_SELECTED_MAX } from "@/lib/bulk-limits";
import {
  BULK_PROGRESS_CHUNK,
  bulkJobAccountedFailed,
  runBulkActionChunks,
  waitForBulkActionJob,
  type BulkProgressState,
  bulkText,
} from "@/lib/bulk-chunks";
import { canManageResellers, canWriteUsers } from "@/lib/permissions";
import { BulkProgressBanner } from "@/components/users/bulk-progress-banner";
import { getUserDisplayStatus } from "@/lib/user-status";
import { UserExpiryCell } from "@/components/users/user-expiry-cell";
import { UserConnectionsCell } from "@/components/users/user-connections-cell";
import { parseOnlineCounts } from "@/lib/user-connections";
import { userSyncHint, userSyncHintIsError } from "@/lib/user-sync-hint";
import { formatSpeedLimit } from "@/lib/speed-units";
import { mergeRealtimeStatus } from "@/lib/realtime-status";
import { prefetchUserExportAllProtocols, prefetchUserExportData, userExportNodesKey } from "@/lib/export-prefetch";
import { formValuesToUserPayload } from "@/lib/user-form-payload";
import { useResellerScope } from "@/hooks/use-reseller-scope";
import {
  actorNodesScopeKey,
  findShopByAdminId,
  isResellerProtocolAllowed,
  ownerShopCatalog,
  shopCatalogBlocksSubmit,
  shopListStatus,
} from "@/lib/reseller-scope";
import {
  USER_PROTOCOL_FILTERS,
  USER_STATUS_FILTERS,
  parseCsvFilter,
  serializeCsvFilter,
} from "@/lib/users-list-filters";
import { QUERY_STALE_MS } from "@/lib/realtime-config";
import { cn } from "@/lib/utils";
import { nodesAllowedForReseller } from "@/lib/node-utils";
import type { User } from "@/types/api";
import { UsersListFilters } from "@/components/users/users-list-filters";
import { UsersResponsiveList } from "@/components/users/users-responsive-list";
import { ShellHeading } from "@/components/layout/shell-heading";
import shellStyles from "@/components/layout/panel-shell.module.css";
import styles from "@/components/users/users.module.css";

const BulkOperationsDialog = dynamic(
  () => import("@/components/users/bulk-operations-dialog").then((m) => m.BulkOperationsDialog),
  { ssr: false },
);
const UserSubscriptionDialog = dynamic(
  () => import("@/components/users/user-subscription-dialog").then((m) => m.UserSubscriptionDialog),
  { ssr: false },
);
const UserFormDialog = dynamic(
  () => import("@/components/users/user-form-dialog").then((m) => m.UserFormDialog),
  { ssr: false },
);
const UnifiedExportModal = dynamic(
  () => import("@/components/users/unified-export-modal").then((m) => m.UnifiedExportModal),
  { ssr: false },
);

const PAGE_SIZE = 50;

function statusDotVariant(user: User) {
  const s = getUserDisplayStatus(user);
  if (s === "active") return "success" as const;
  if (s === "expired") return "warning" as const;
  return "muted" as const;
}

export default function UsersPageContent() {
  const { t } = useI18n();
  const router = usePanelRouter();
  const path = usePanelPath();
  const usersListPath = path("/users");
  const canWrite = canWriteUsers(useAdminSession()?.permissions);
  const canManageShops = canManageResellers(useAdminSession()?.permissions);
  const { isReseller, allowedProtocols, scopeReady } = useResellerScope();
  const searchParams = useSearchParams();
  const queryClient = useQueryClient();

  const page = Math.max(1, Number(searchParams.get("page") || "1"));
  const usernameQ = searchParams.get("username") || searchParams.get("search") || "";
  const statusFilters = parseCsvFilter(searchParams.get("status"), USER_STATUS_FILTERS);
  const protocolFilters = parseCsvFilter(searchParams.get("protocol"), USER_PROTOCOL_FILTERS);
  const onlineFilter = searchParams.get("online") || "all";
  const resellerFilter = searchParams.get("reseller") || "mine";

  const [createOpen, setCreateOpen] = useState(false);
  const [editingUser, setEditingUser] = useState<User | null>(null);
  const [editContext] = useState(() => ({ generation: 0 }));
  const editingGeneration = editContext.generation;
  const [updateVersions] = useState(() => new Map<number, number>());
  const [rowSelection, setRowSelection] = useState<RowSelectionState>({});
  const [sorting, setSorting] = useState<SortingState>([]);
  const [bulkDeleteOpen, setBulkDeleteOpen] = useState(false);
  const [bulkDeleteProgress, setBulkDeleteProgress] = useState<BulkProgressState | null>(null);
  const [bulkDeleting, setBulkDeleting] = useState(false);
  const [bulkActionBusy, setBulkActionBusy] = useState(false);
  const [bulkResetOpen, setBulkResetOpen] = useState(false);
  const [bulkDialogOpen, setBulkDialogOpen] = useState(false);
  const [bulkDialogTab, setBulkDialogTab] = useState<"create" | "modify">("create");
  const [listRefreshing, setListRefreshing] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<User | null>(null);
  const [resetTrafficTarget, setResetTrafficTarget] = useState<User | null>(null);
  const [exportUser, setExportUser] = useState<User | null>(null);
  const [subUser, setSubUser] = useState<User | null>(null);

  const overlaysPaused =
    createOpen ||
    editingUser != null ||
    exportUser != null ||
    subUser != null ||
    deleteTarget != null ||
    bulkDeleteOpen ||
    bulkDeleting ||
    bulkActionBusy ||
    bulkResetOpen ||
    bulkDialogOpen;

  const resetPageCursor = useCallback((params: URLSearchParams) => {
    params.set("page", "1");
    params.delete("c");
  }, []);

  const usernameSearch = useDebouncedUrlParam("username", 300, resetPageCursor);

  const usernameQuery = usernameSearch.debouncedValue.trim();
  const usernamePending = usernameQuery !== usernameQ.trim();
  const listPage = usernamePending ? 1 : page;
  const offset = (listPage - 1) * PAGE_SIZE;
  const onlineParam =
    onlineFilter === "yes" ? true : onlineFilter === "no" ? false : undefined;
  const resellerIdParam =
    canManageShops && resellerFilter !== "mine" && /^\d+$/.test(resellerFilter)
      ? Number(resellerFilter)
      : undefined;

  const resellersQuery = useQuery({
    queryKey: ["resellers", "users-filter"],
    queryFn: resellersApi.list,
    enabled: canManageShops,
    staleTime: 120_000,
  });

  const statusFilterKey = statusFilters.join(",");
  const protocolFilterKey = protocolFilters.join(",");

  const usersQuery = useUsersList(
    {
      limit: PAGE_SIZE,
      offset,
      username: usernameQuery || undefined,
      status: statusFilterKey || undefined,
      protocol: protocolFilterKey || undefined,
      online: onlineParam,
      reseller_id: resellerIdParam,
    },
    { paused: overlaysPaused },
  );

  const users = useMemo(() => usersQuery.data?.items ?? [], [usersQuery.data?.items]);
  const totalCount = usersQuery.data?.total_count ?? 0;
  const filtersApplied =
    usernameQuery.length > 0 ||
    usernameSearch.value.trim().length > 0 ||
    statusFilters.length > 0 ||
    protocolFilters.length > 0 ||
    onlineFilter === "yes" ||
    onlineFilter === "no" ||
    (canManageShops && resellerFilter !== "mine");

  useEffect(() => {
    setRowSelection({});
  }, [page, usernameQ, statusFilterKey, protocolFilterKey, onlineFilter, resellerFilter]);

  const { data: onlineCounts, realtimeStatus: sessionsRealtime } = useOnlineSessionCounts({
    paused: overlaysPaused,
  });
  const realtimeStatus = mergeRealtimeStatus(usersQuery.realtimeStatus, sessionsRealtime);
  const now = useTickingNow();

  const liveByUserId = useMemo(() => parseOnlineCounts(onlineCounts), [onlineCounts]);
  const onlineUserIds = useMemo(() => new Set(liveByUserId.keys()), [liveByUserId]);

  const nodesQuery = useQuery({
    queryKey: isReseller ? ["reseller-nodes"] : ["nodes", "assignable"],
    queryFn: isReseller ? resellersApi.meNodes : () => nodesApi.list({ assignable: true }),
    staleTime: 120_000,
    refetchOnMount: false,
  });

  const shopList = shopListStatus(resellersQuery);
  const shopRow = useMemo(
    () => findShopByAdminId(resellersQuery.data, resellerIdParam),
    [resellerIdParam, resellersQuery.data],
  );

  const shopAllowedNodeIds = shopRow?.allowed_node_ids;
  const filterCatalog = useMemo(
    () =>
      ownerShopCatalog({
        isReseller,
        shopAdminId: resellerIdParam,
        listStatus: shopList,
        shop: shopRow,
      }),
    [isReseller, resellerIdParam, shopList, shopRow],
  );
  const shopFilterPending = filterCatalog.pending;
  const shopFilterBlocked = shopCatalogBlocksSubmit(filterCatalog);
  const shopAllowedProtocols = filterCatalog.allowedProtocols;
  const editingShopRow = useMemo(
    () => findShopByAdminId(resellersQuery.data, editingUser?.reseller_id),
    [editingUser?.reseller_id, resellersQuery.data],
  );
  const editingCatalog = useMemo(
    () =>
      ownerShopCatalog({
        isReseller,
        shopAdminId: editingUser?.reseller_id,
        listStatus: shopList,
        shop: editingShopRow,
      }),
    [isReseller, editingUser?.reseller_id, shopList, editingShopRow],
  );
  const refetchShops = resellersQuery.refetch;
  const retryShopCatalog = useCallback(() => {
    void refetchShops();
  }, [refetchShops]);

  const listProtocolCatalog = shopAllowedProtocols ?? allowedProtocols;

  const placementNodes = useMemo(() => {
    if (shopFilterBlocked) return [];
    return nodesAllowedForReseller(nodesQuery.data ?? [], shopAllowedNodeIds);
  }, [nodesQuery.data, shopAllowedNodeIds, shopFilterBlocked]);

  const createMutation = useMutation({
    mutationFn: (payload: Parameters<typeof usersApi.create>[0]) =>
      usersApi.create(payload, resellerIdParam),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["users"] });
      queryClient.invalidateQueries({ queryKey: ["reseller-me"] });
      toast.success(t("users.toasts.createSuccess"));
    },
    onError: (e: Error) => toast.error(e instanceof ApiError ? e.message : t("common.error")),
  });

  const updateMutation = useMutation({
    mutationKey: ["users", "update"],
    mutationFn: ({ id, payload }: { id: number; payload: Parameters<typeof usersApi.update>[1] }) => {
      const keys = Object.keys(payload);
      const onlyActiveToggle = keys.length === 1 && keys[0] === "is_active";
      return usersApi.update(id, payload, onlyActiveToggle ? 45_000 : undefined);
    },
    onMutate: async ({ id, payload }) => {
      const version = (updateVersions.get(id) ?? 0) + 1;
      updateVersions.set(id, version);
      const keys = Object.keys(payload);
      const onlyActiveToggle = keys.length === 1 && keys[0] === "is_active";
      if (!onlyActiveToggle || typeof payload.is_active !== "boolean") {
        return undefined;
      }
      await queryClient.cancelQueries({ queryKey: ["users"] });
      const previous = queryClient.getQueriesData<{ items: Array<{ id: number; is_active: boolean }> }>({
        queryKey: ["users", "page"],
      });
      queryClient.setQueriesData<{ items: Array<{ id: number; is_active: boolean }> }>(
        { queryKey: ["users", "page"] },
        (old) => {
          if (!old?.items) return old;
          return {
            ...old,
            items: old.items.map((u) =>
              u.id === id ? { ...u, is_active: Boolean(payload.is_active) } : u,
            ),
          };
        },
      );
      return { previous, version };
    },
    onSuccess: (data, variables) => {
      const keys = Object.keys(variables.payload).filter((k) => k !== undefined);
      const onlyActiveToggle = keys.length === 1 && keys[0] === "is_active";
      if (data) {
        queryClient.setQueriesData<{ items: Array<{ id: number }> }>(
          { queryKey: ["users", "page"] },
          (old) => {
            if (!old?.items) return old;
            return {
              ...old,
              items: old.items.map((u) => (u.id === data.id ? { ...u, ...data } : u)),
            };
          },
        );
      }
      if (!onlyActiveToggle) {
        void queryClient.invalidateQueries({ queryKey: ["users"] });
        void queryClient.invalidateQueries({ queryKey: ["reseller-me"] });
      }
      if (onlyActiveToggle && variables.payload.is_active === true)
        toast.success(t("users.toasts.enableSuccess"));
      else if (onlyActiveToggle && variables.payload.is_active === false)
        toast.success(t("users.toasts.disableSuccess"));
      else toast.success(t("users.toasts.updateSuccess"));
    },
    onError: (e: Error, variables, context) => {
      const previous = context?.previous;
      if (context && previous && updateVersions.get(variables.id) === context.version) {
        for (const [key, data] of previous) {
          const before = data?.items.find((user) => user.id === variables.id);
          if (!before) continue;
          queryClient.setQueryData<typeof data>(key, (current) => {
            if (!current?.items) return current;
            return {
              ...current,
              items: current.items.map((user) =>
                user.id === variables.id ? { ...user, is_active: before.is_active } : user,
              ),
            };
          });
        }
      }
      toast.error(e instanceof ApiError ? e.message : t("common.error"));
    },
    onSettled: () => {
      if (queryClient.isMutating({ mutationKey: ["users", "update"] }) === 1) {
        void queryClient.invalidateQueries({ queryKey: ["users"] });
      }
    },
  });

  const resetTrafficMutation = useMutation({
    mutationFn: (id: number) => trafficApi.resetUser(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["users"] });
      queryClient.invalidateQueries({ queryKey: ["traffic"] });
      toast.success(t("users.toasts.resetTrafficSuccess"));
    },
    onError: (e: Error) => toast.error(e instanceof ApiError ? e.message : t("common.error")),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: number) => usersApi.delete(id),
    onSuccess: (deleted) => {
      queryClient.invalidateQueries({ queryKey: ["users"] });
      queryClient.invalidateQueries({ queryKey: ["sessions"] });
      queryClient.invalidateQueries({ queryKey: ["traffic"] });
      queryClient.invalidateQueries({ queryKey: ["reseller-me"] });
      setDeleteTarget(null);
      setRowSelection({});
      toast.success(t("users.toasts.deleteSuccessNamed", { username: deleted.username }));
    },
    onError: (e: Error) => toast.error(e instanceof ApiError ? e.message : t("common.error")),
  });

  function setParams(updates: Record<string, string | null>, opts?: { keepPage?: boolean }) {
    const p = new URLSearchParams(searchParams.toString());
    for (const [k, v] of Object.entries(updates)) {
      if (v == null || v === "" || v === "all" || (k === "reseller" && v === "mine")) p.delete(k);
      else p.set(k, v);
    }
    const pageOnly = "page" in updates && Object.keys(updates).length === 1;
    if (!pageOnly && !opts?.keepPage) {
      if (!("page" in updates)) {
        p.set("page", "1");
      }
      p.delete("c");
    }
    const qs = p.toString();
    router.replace(qs ? `${usersListPath}?${qs}` : usersListPath);
  }

  function goToPage(targetPage: number) {
    setParams({ page: String(Math.max(1, targetPage)) });
  }

  useEffect(() => {
    if (!usersQuery.data || usersQuery.isPending || usersQuery.isError || usersQuery.isFetching) return;
    const lastPage = Math.max(1, Math.ceil(totalCount / PAGE_SIZE));
    if (listPage <= lastPage) return;
    const params = new URLSearchParams(searchParams.toString());
    params.set("page", String(lastPage));
    params.delete("c");
    router.replace(`${usersListPath}?${params.toString()}`);
  }, [listPage, totalCount, usersQuery.data, usersQuery.isPending, usersQuery.isError,
    usersQuery.isFetching, searchParams, router, usersListPath]);

  useEffect(() => {
    if (isReseller && !scopeReady) return;
    if (filterCatalog.pending) return;
    const next = protocolFilters.filter((id) =>
      isResellerProtocolAllowed(listProtocolCatalog, id),
    );
    if (next.length === protocolFilters.length) return;
    setParams({ protocol: next.length ? next.join(",") : null, page: "1" });
    // eslint-disable-next-line react-hooks/exhaustive-deps -- reset only when the allowed set changes
  }, [
    allowedProtocols,
    shopAllowedProtocols,
    protocolFilterKey,
    isReseller,
    scopeReady,
    resellerIdParam,
    filterCatalog.pending,
  ]);

  useEffect(() => {
    if (isReseller || resellerFilter === "mine" || !resellersQuery.data) return;
    if (resellersQuery.data.some((item) => String(item.admin_id) === resellerFilter)) return;
    setParams({ reseller: null, page: "1" });
    // eslint-disable-next-line react-hooks/exhaustive-deps -- drop stale reseller ids after the list loads
  }, [isReseller, resellerFilter, resellersQuery.data]);

  useEffect(() => {
    const canonicalStatus = serializeCsvFilter(statusFilters);
    const canonicalProtocol = serializeCsvFilter(protocolFilters);
    const canonicalOnline = onlineFilter === "yes" || onlineFilter === "no" ? onlineFilter : null;
    const updates: Record<string, string | null> = {};
    if ((searchParams.get("status") || null) !== canonicalStatus) updates.status = canonicalStatus;
    if ((searchParams.get("protocol") || null) !== canonicalProtocol) {
      updates.protocol = canonicalProtocol;
    }
    if ((searchParams.get("online") || null) !== canonicalOnline) updates.online = canonicalOnline;
    if (Object.keys(updates).length === 0) return;
    setParams(updates, { keepPage: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps -- rewrite only when the parsed URL is not canonical
  }, [statusFilterKey, protocolFilterKey, onlineFilter, searchParams]);

  const resellerOptions = useMemo(() => {
    const items = [
      { value: "mine", label: t("users.filters.myUsers") },
      ...(Array.isArray(resellersQuery.data) ? resellersQuery.data : []).map((item) => ({
        value: String(item.admin_id),
        label: item.username,
      })),
    ];
    if (
      !isReseller &&
      /^\d+$/.test(resellerFilter) &&
      !items.some((item) => item.value === resellerFilter)
    ) {
      items.push({ value: resellerFilter, label: `#${resellerFilter}` });
    }
    return items;
  }, [isReseller, resellerFilter, resellersQuery.data, t]);

  const shopName = useMemo(() => {
    if (resellerIdParam == null) return null;
    return (
      shopRow?.username ??
      resellerOptions.find((item) => item.value === String(resellerIdParam))?.label ??
      null
    );
  }, [resellerIdParam, shopRow, resellerOptions]);

  const prefetchExport = useCallback(
    (user: User) => {
      void prefetchUserExportData(queryClient, user);
    },
    [queryClient],
  );

  const selectedIds = useMemo(
    () =>
      Object.keys(rowSelection)
        .filter((k) => rowSelection[k])
        .map((k) => Number(k))
        .filter((id) => Number.isFinite(id)),
    [rowSelection],
  );

  const selectedOverLimit = selectedIds.length > BULK_SELECTED_MAX;

  function guardSelectedBulk(actionLabel: string): boolean {
    if (selectedIds.length === 0) {
      toast.error(t("users.toasts.selectAtLeastOne"));
      return false;
    }
    if (selectedIds.length > BULK_SELECTED_MAX) {
      toast.error(t("users.bulkSelectedLimit", { max: BULK_SELECTED_MAX }), {
        description: t("users.bulkTooManyForAction", { action: actionLabel }),
      });
      return false;
    }
    return true;
  }

  const handleEdit = useCallback((user: User) => {
    const generation = ++editContext.generation;
    setEditingUser(user);
    void usersApi.get(user.id).then((fresh) => {
      if (editContext.generation !== generation) return;
      setEditingUser((current) => (current?.id === fresh.id ? fresh : current));
    }).catch(() => {
    });
  }, [editContext]);

  const openExport = useCallback(
    (user: User) => {
      setExportUser(user);
      void (async () => {
        try {
          const assigned = await queryClient.fetchQuery({
            queryKey: userExportNodesKey(user.id),
            queryFn: () => usersApi.listNodes(user.id),
            staleTime: QUERY_STALE_MS,
          });
          const nodeId = assigned[0]?.id;
          if (nodeId) {
            await prefetchUserExportAllProtocols(queryClient, user, nodeId);
          }
        } catch {
          void prefetchUserExportAllProtocols(queryClient, user);
        }
      })();
    },
    [queryClient],
  );
  const openSubscription = useCallback((user: User) => setSubUser(user), []);

  const columns = useMemo<ColumnDef<User>[]>(() => {
    const base: ColumnDef<User>[] = [];

    if (canWrite) {
      base.push({
        id: "select",
        header: ({ table }) => (
          <Checkbox
            checked={table.getIsAllPageRowsSelected() || (table.getIsSomePageRowsSelected() && "indeterminate")}
            onCheckedChange={(v) => table.toggleAllPageRowsSelected(!!v)}
            aria-label={t("users.columns.selectAll")}
          />
        ),
        cell: ({ row }) => (
          <Checkbox
            checked={row.getIsSelected()}
            onCheckedChange={(v) => row.toggleSelected(!!v)}
            aria-label={t("users.columns.selectRow")}
          />
        ),
        size: 40,
      });
    }

    base.push(
      {
        id: "statusDot",
        header: "",
        cell: ({ row }) => <StatusDot variant={statusDotVariant(row.original)} />,
        size: 24,
      },
      {
        accessorKey: "username",
        header: t("users.columns.username"),
        cell: ({ row }) => {
          const hint = userSyncHint(row.original, t);
          return (
            <div className="flex min-w-0 flex-col">
              <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                <Link
                  href={path(`/users/${row.original.id}`)}
                  className="user-name font-medium hover:underline"
                >
                  {row.original.username}
                </Link>
                {hint ? (
                  <span
                    className={
                      userSyncHintIsError(row.original)
                        ? "text-xs text-destructive"
                        : "text-xs text-muted-foreground"
                    }
                  >
                    {hint}
                  </span>
                ) : null}
                {row.original.owner_override && row.original.is_active ? (
                  <Badge
                    variant="outline"
                    className="font-normal"
                    title={t("users.status.ownerOverrideHint")}
                  >
                    {t("users.status.ownerOverride")}
                  </Badge>
                ) : null}
              </div>
            </div>
          );
        },
      },
      {
        id: "online",
        header: t("users.columns.online"),
        cell: ({ row }) => <OnlineStatus online={onlineUserIds.has(row.original.id)} />,
      },
      {
        id: "active",
        header: t("users.columns.account"),
        cell: ({ row }) => {
          if (!canWrite) {
            return row.original.is_active ? t("users.status.active") : t("users.status.disabled");
          }
          const togglingThis =
            updateMutation.isPending && updateMutation.variables?.id === row.original.id;
          return (
            <UserActiveToggle
              active={row.original.is_active}
              disabled={togglingThis}
              onToggle={(next) =>
                updateMutation.mutate({
                  id: row.original.id,
                  payload: { is_active: next },
                })
              }
            />
          );
        },
      },
      {
        id: "usage",
        header: t("users.columns.traffic"),
        cell: ({ row }) => (
          <UsageBar
            usedBytes={row.original.usage_bytes}
            limitBytes={row.original.data_limit_bytes ?? null}
            className="min-w-[6.5rem] max-md:min-w-[5.5rem]"
          />
        ),
      },
      {
        id: "speed",
        header: t("users.columns.speedLimit"),
        cell: ({ row }) => formatSpeedLimit(row.original.speed_limit_kbps),
      },
      {
        id: "expiry",
        header: t("users.columns.expiry"),
        cell: ({ row }) => <UserExpiryCell user={row.original} now={now} />,
      },
      {
        id: "connections",
        header: t("users.columns.maxConn"),
        cell: ({ row }) => (
          <UserConnectionsCell
            live={onlineCounts == null ? null : liveByUserId.get(row.original.id) ?? 0}
            maxConnections={row.original.max_connections}
            mode={row.original.connection_limit_mode}
          />
        ),
      },
      {
        id: "protocols",
        header: t("users.columns.protocols"),
        cell: ({ row }) => (
          <UserProtocolBadges user={row.original} allowedProtocols={allowedProtocols} />
        ),
      },
      {
        id: "actions",
        header: "",
        cell: ({ row }) => (
          <UserRowActions
            compact
            supplementalDetails={row.original.note ? <div className={styles.menuDetails}>
              <dl className={styles.detailGrid}>
                <div className={styles.detailWide}><dt>{t("users.form.note")}</dt><dd>{row.original.note}</dd></div>
              </dl>
            </div> : undefined}
            readOnly={!canWrite}
            onExport={() => openExport(row.original)}
            onExportHover={() => prefetchExport(row.original)}
            onSubscription={() => openSubscription(row.original)}
            onEdit={() => void handleEdit(row.original)}
            onResetTraffic={() => setResetTrafficTarget(row.original)}
            onDelete={() => setDeleteTarget(row.original)}
            resettingTraffic={
              resetTrafficMutation.isPending && resetTrafficMutation.variables === row.original.id
            }
            deleting={deleteMutation.isPending && deleteTarget?.id === row.original.id}
          />
        ),
      },
    );

    return base;
  }, [
      t,
      canWrite,
      path,
      now,
      liveByUserId,
      onlineCounts,
      onlineUserIds,
      handleEdit,
      openExport,
      prefetchExport,
      openSubscription,
      updateMutation,
      resetTrafficMutation,
      deleteMutation.isPending,
      deleteTarget?.id,
      allowedProtocols,
    ],
  );

  const table = useReactTable({
    data: users,
    columns,
    state: { rowSelection, sorting },
    onRowSelectionChange: setRowSelection,
    onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getRowId: (row) => String(row.id),
  });

  async function bulkEnable(enable: boolean) {
    if (bulkActionBusy || bulkDeleting) return;
    if (!guardSelectedBulk(enable ? "enable" : "disable")) return;
    setBulkActionBusy(true);
    try {
      const started = await usersApi.bulkAction(
        {
          action: enable ? "enable" : "disable",
          scope: "selected",
          user_ids: selectedIds,
        },
        resellerIdParam,
      );
      const result = await waitForBulkActionJob(
        started.job_id,
        started.target_count,
        enable ? t("users.bulkProgress.enabling") : t("users.bulkProgress.disabling"),
        (jobId) => usersApi.bulkActionJobStatus(jobId),
        () => undefined,
      );
      queryClient.invalidateQueries({ queryKey: ["users"] });
      setRowSelection({});
      const failed = bulkJobAccountedFailed(result);
      toast.success(
        failed > 0
          ? enable
            ? t("users.toasts.bulkEnablePartial", {
                processed: result.processed_count,
                failed,
              })
            : t("users.toasts.bulkDisablePartial", {
                processed: result.processed_count,
                failed,
              })
          : enable
            ? t("users.toasts.usersEnabled")
            : t("users.toasts.usersDisabled"),
      );
      const enableWarnings = (result.warnings ?? []).map(bulkText);
      if (enableWarnings.length > 0) {
        toast.message(t("users.toasts.note"), {
          description: enableWarnings.slice(0, 2).join("\n"),
        });
      }
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : t("users.toasts.bulkUpdateFailed"));
    } finally {
      setBulkActionBusy(false);
    }
  }

  async function bulkResetTraffic() {
    if (bulkActionBusy || bulkDeleting) return;
    if (!guardSelectedBulk("reset traffic")) return;
    setBulkActionBusy(true);
    try {
      const started = await usersApi.bulkAction(
        {
          action: "reset_traffic",
          scope: "selected",
          user_ids: selectedIds,
        },
        resellerIdParam,
      );
      const result = await waitForBulkActionJob(
        started.job_id,
        started.target_count,
        t("users.bulkProgress.resetting"),
        (jobId) => usersApi.bulkActionJobStatus(jobId),
        () => undefined,
      );
      queryClient.invalidateQueries({ queryKey: ["users"] });
      queryClient.invalidateQueries({ queryKey: ["traffic"] });
      setRowSelection({});
      setBulkResetOpen(false);
      const failed = bulkJobAccountedFailed(result);
      toast.success(
        failed > 0
          ? t("users.bulkDialog.updatedPartial", {
              processed: result.processed_count,
              failed,
            })
          : t("users.toasts.trafficResetCount", { count: result.processed_count }),
      );
      const resetWarnings = (result.warnings ?? []).map(bulkText);
      if (resetWarnings.length > 0) {
        toast.message(t("users.toasts.note"), {
          description: resetWarnings.slice(0, 2).join("\n"),
        });
      }
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : t("users.toasts.resetFailed"));
    } finally {
      setBulkActionBusy(false);
    }
  }

  async function bulkDelete() {
    if (!guardSelectedBulk("delete")) return;
    const total = selectedIds.length;
    if (total === 0) return;
    setBulkDeleting(true);
    setBulkDeleteProgress({ done: 0, total, label: t("users.bulkProgress.deleting") });
    try {
      const aggregate = await runBulkActionChunks(
        selectedIds,
        BULK_PROGRESS_CHUNK,
        t("users.bulkProgress.deleting"),
        (ids) =>
          usersApi.bulkAction(
            {
              action: "delete",
              scope: "selected",
              user_ids: ids,
            },
            resellerIdParam,
          ),
        (jobId) => usersApi.bulkActionJobStatus(jobId),
        setBulkDeleteProgress,
      );
      queryClient.invalidateQueries({ queryKey: ["users"] });
      queryClient.invalidateQueries({ queryKey: ["sessions"] });
      queryClient.invalidateQueries({ queryKey: ["traffic"] });
      queryClient.invalidateQueries({ queryKey: ["reseller-me"] });
      setRowSelection({});
      setBulkDeleteOpen(false);
      if (aggregate.failed > 0) {
        toast.success(
          t("users.toasts.deletePartial", {
            processed: aggregate.processed,
            failed: aggregate.failed,
          }),
        );
        if (aggregate.errorMessages.length > 0) {
          toast.message(t("users.toasts.someDeletesFailed"), {
            description: aggregate.errorMessages.slice(0, 3).join("\n"),
          });
        }
      } else if (aggregate.warnings.length > 0) {
        toast.success(t("users.toasts.deletedFromPanel", { count: aggregate.processed }));
        toast.message(t("users.toasts.note"), { description: aggregate.warnings.slice(0, 2).join("\n") });
      } else {
        toast.success(t("users.toasts.deletedCount", { count: aggregate.processed }));
      }
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : t("users.toasts.deleteFailed"));
    } finally {
      setBulkDeleting(false);
      setBulkDeleteProgress(null);
    }
  }

  function openBulkDialog(tab: "create" | "modify") {
    if (tab === "modify" && selectedOverLimit) {
      toast.error(t("users.bulkSelectedLimit", { max: BULK_SELECTED_MAX }));
      return;
    }
    setBulkDialogTab(tab);
    setBulkDialogOpen(true);
  }

  function onBulkComplete() {
    void queryClient.invalidateQueries({ queryKey: ["users"] });
    void queryClient.invalidateQueries({ queryKey: ["sessions"] });
    void queryClient.invalidateQueries({ queryKey: ["traffic"] });
    void queryClient.invalidateQueries({ queryKey: ["reseller-me"] });
    setRowSelection({});
  }

  async function handleListRefresh() {
    setListRefreshing(true);
    try {
      await usersQuery.refetch();
      void queryClient.invalidateQueries({ queryKey: ["sessions"] });
    } finally {
      setListRefreshing(false);
    }
  }

  const pageActions = (
<>
            <RealtimeIndicator status={realtimeStatus} />
            <Button
              data-panel-icon-button
              variant="outline"
              size="sm"
              className="shrink-0"
              disabled={listRefreshing}
              onClick={() => void handleListRefresh()}
            >
              <RefreshCw className={cn("h-4 w-4", listRefreshing && "animate-spin")} />
              <span className="sr-only sm:not-sr-only sm:inline">{t("common.refresh")}</span>
            </Button>
            {canWrite ? (
              <>
                <Button
                  data-panel-icon-button
                  variant="outline"
                  size="sm"
                  className="shrink-0"
                  disabled={shopFilterPending}
                  onClick={() => openBulkDialog("create")}
                >
                  <Layers className="h-4 w-4" />
                  <span className="hidden sm:inline">{t("users.bulk")}</span>
                </Button>
                <Button
                  variant="default"
                  size="sm"
                  className="shrink-0"
                  disabled={shopFilterPending}
                  onClick={() => setCreateOpen(true)}
                >
                  <Plus className="h-4 w-4" />
                  <span className="hidden sm:inline">{t("users.createUser")}</span>
                  <span className="sm:hidden">{t("common.create")}</span>
                </Button>
              </>
            ) : null}
          </>
  );
  const selectionActions = (
<BulkActionsBar
        className={styles.selectionBar}
        count={canWrite ? selectedIds.length : 0}
        onClear={() => setRowSelection({})}
        hint={
          selectedOverLimit
            ? t("users.bulkSelectedLimit", { max: BULK_SELECTED_MAX })
            : selectedIds.length > 0
              ? t("users.bulkQuickLimitHint", { max: BULK_SELECTED_MAX })
              : undefined
        }
        actions={[
          {
            id: "more",
            label: t("users.bulkMore"),
            icon: Layers,
            onClick: () => openBulkDialog("modify"),
            disabled: selectedOverLimit || bulkActionBusy || bulkDeleting,
          },
          {
            id: "enable",
            label: t("users.enable"),
            icon: Power,
            onClick: () => void bulkEnable(true),
            disabled: selectedOverLimit || bulkActionBusy || bulkDeleting,
          },
          {
            id: "disable",
            label: t("users.disable"),
            icon: PowerOff,
            onClick: () => void bulkEnable(false),
            disabled: selectedOverLimit || bulkActionBusy || bulkDeleting,
          },
          {
            id: "delete",
            label: t("common.delete"),
            icon: Trash2,
            destructive: true,
            onClick: () => setBulkDeleteOpen(true),
            disabled: selectedOverLimit || bulkActionBusy || bulkDeleting,
          },
          {
            id: "reset",
            label: t("users.resetTraffic"),
            icon: RefreshCw,
            onClick: () => setBulkResetOpen(true),
            disabled: selectedOverLimit || bulkActionBusy || bulkDeleting,
          },
        ]}
      />
  );

  return (
    <div className={cn(styles.users, "page-stack space-y-6")}>
      <ShellHeading>
      <PageHeader
        title={t("users.title")}
        description={
          shopName
            ? t("users.descriptionShop", { name: shopName })
            : t("users.description")
        }

      />
      </ShellHeading>

      {selectionActions}
      <Card className="enterprise-card overflow-hidden">
        <CardContent data-users-list-content className="space-y-4 px-3 pt-4 sm:px-6 sm:pt-6">
          <div data-users-toolbar className="flex min-w-0 flex-wrap items-center gap-2">
            <div data-users-search className="relative min-w-[min(100%,16rem)] flex-1 sm:max-w-md">
              <Search className="absolute start-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                id="users-username-filter"
                className="ps-9"
                placeholder={t("users.searchPlaceholder")}
                value={usernameSearch.value}
                onChange={(e) => usernameSearch.setValue(e.target.value)}
                onKeyDown={(event) => {
                  if (event.key !== "Enter") return;
                  event.preventDefault();
                  usernameSearch.flush();
                }}
                aria-label={t("users.searchPlaceholder")}
              />
            </div>
            <UsersListFilters
              statuses={statusFilters}
              protocols={protocolFilters}
              online={onlineFilter === "yes" || onlineFilter === "no" ? onlineFilter : "all"}
              reseller={resellerFilter}
              isReseller={isReseller || !canManageShops}
              allowedProtocols={listProtocolCatalog}
              resellerOptions={resellerOptions}
              onChange={(updates) => setParams({ ...updates, page: "1" })}
            />
            <div data-users-page-actions className={styles.pageActions}>{pageActions}</div>
          </div>
          {usersQuery.isError ? (
            <ErrorState onRetry={() => usersQuery.refetch()} />
          ) : usersQuery.isPending ? (
            <TableSkeleton rows={8} cols={7} />
          ) : users.length === 0 ? (
            <EmptyState
              icon={UsersIcon}
              title={
                shopName &&
                usernameQuery.length === 0 &&
                statusFilters.length === 0 &&
                protocolFilters.length === 0 &&
                onlineFilter === "all"
                  ? t("users.emptyShopTitle")
                  : filtersApplied
                    ? t("users.emptyFilteredTitle")
                    : t("users.noUsersTitle")
              }
              description={
                shopName &&
                usernameQuery.length === 0 &&
                statusFilters.length === 0 &&
                protocolFilters.length === 0 &&
                onlineFilter === "all"
                  ? t("users.emptyShopDesc", { name: shopName })
                  : filtersApplied
                    ? t("users.emptyFilteredDesc")
                    : t("users.noUsersDesc")
              }
              action={
                canWrite ? (
                  <Button size="sm" onClick={() => setCreateOpen(true)}>
                    <Plus className="h-4 w-4" />
                    {t("users.createUser")}
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <div className="space-y-4">
              <UsersResponsiveList table={table} onlineUserIds={onlineUserIds} />

              <OffsetPagination
                page={listPage}
                pageSize={PAGE_SIZE}
                totalCount={totalCount}
                disabled={usersQuery.isFetching}
                onPageChange={goToPage}
                className="border-t border-border pt-4"
                emptyLabel={t("users.emptyFilteredTitle")}
              />
            </div>
          )}
        </CardContent>
      </Card>


      <AlertDialog
        open={bulkDeleteOpen}
        onOpenChange={(open) => {
          if (bulkDeleting) return;
          setBulkDeleteOpen(open);
        }}
      >
        <AlertDialogContent className={`apd-neo-tokens ${shellStyles.dialog}`}>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("users.dialogs.bulkDeleteTitle", { count: selectedIds.length })}</AlertDialogTitle>
            <AlertDialogDescription>{t("users.dialogs.bulkDeleteDesc")}</AlertDialogDescription>
          </AlertDialogHeader>
          {bulkDeleteProgress ? <BulkProgressBanner progress={bulkDeleteProgress} /> : null}
          <AlertDialogFooter>
            <AlertDialogCancel disabled={bulkDeleting}>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={bulkDeleting}
              onClick={(e) => {
                e.preventDefault();
                void bulkDelete();
              }}
            >
              {bulkDeleting && bulkDeleteProgress
                ? `${bulkDeleteProgress.done}/${bulkDeleteProgress.total}`
                : bulkDeleting
                  ? t("users.dialogs.deleting")
                  : t("users.dialogs.deleteConfirm")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={bulkResetOpen} onOpenChange={setBulkResetOpen}>
        <AlertDialogContent className={`apd-neo-tokens ${shellStyles.dialog}`}>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("users.dialogs.bulkResetTitle", { count: selectedIds.length })}</AlertDialogTitle>
            <AlertDialogDescription>{t("users.dialogs.bulkResetDesc")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              disabled={bulkActionBusy || bulkDeleting}
              onClick={() => void bulkResetTraffic()}
            >
              {bulkActionBusy ? t("users.dialogs.resetting") : t("users.resetTraffic")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <BulkOperationsDialog
        open={bulkDialogOpen}
        onOpenChange={setBulkDialogOpen}
        selectedUserIds={selectedIds}
        initialTab={bulkDialogTab}
        onComplete={onBulkComplete}
        assignableNodes={placementNodes}
        assignableNodesReady={nodesQuery.isSuccess && !shopFilterBlocked}
        resellerId={resellerIdParam}
        shopName={shopName}
        shopCatalog={filterCatalog}
        onRetryShopCatalog={retryShopCatalog}
        shopCatalogRetrying={resellersQuery.isFetching}
      />

      <AlertDialog open={deleteTarget != null} onOpenChange={(open) => !open && setDeleteTarget(null)}>
        <AlertDialogContent className={`apd-neo-tokens ${shellStyles.dialog}`}>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("users.dialogs.deleteTitle", { username: deleteTarget?.username ?? "" })}
            </AlertDialogTitle>
            <AlertDialogDescription>{t("users.dialogs.deleteDesc")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={deleteMutation.isPending}
              onClick={() => deleteTarget && deleteMutation.mutate(deleteTarget.id)}
            >
              {t("users.dialogs.deleteConfirm")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog
        open={resetTrafficTarget != null}
        onOpenChange={(open) => !open && setResetTrafficTarget(null)}
      >
        <AlertDialogContent className={`apd-neo-tokens ${shellStyles.dialog}`}>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("users.dialogs.resetTrafficTitle", { username: resetTrafficTarget?.username ?? "" })}
            </AlertDialogTitle>
            <AlertDialogDescription>{t("users.dialogs.resetTrafficDesc")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              disabled={resetTrafficMutation.isPending}
              onClick={(e) => {
                e.preventDefault();
                if (!resetTrafficTarget) return;
                const id = resetTrafficTarget.id;
                const generation = editContext.generation;
                void resetTrafficMutation.mutateAsync(id).then(async () => {
                  setResetTrafficTarget(null);
                  if (editingUser?.id === id && editContext.generation === generation) {
                    try {
                      const fresh = await usersApi.get(id);
                      if (editContext.generation === generation) {
                        setEditingUser((current) => current?.id === id ? fresh : current);
                      }
                    } catch {
                    }
                  }
                });
              }}
            >
              {resetTrafficMutation.isPending ? t("users.dialogs.resetting") : t("users.resetTraffic")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {exportUser && (
        <UnifiedExportModal
          user={exportUser}
          open
          onOpenChange={(open) => {
            if (!open) setExportUser(null);
          }}
        />
      )}

      <UserSubscriptionDialog
        user={subUser}
        open={subUser != null}
        onOpenChange={(open) => {
          if (!open) setSubUser(null);
        }}
      />

      <UserFormDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        mode="create"
        nodesScopeKey={actorNodesScopeKey(isReseller, resellerIdParam, filterCatalog)}
        shopName={shopName}
        shopCatalog={filterCatalog}
        onRetryShopCatalog={retryShopCatalog}
        shopCatalogRetrying={resellersQuery.isFetching}
        loadNodes={
          isReseller
            ? () => resellersApi.meNodes()
            : async () => {
                if (shopFilterBlocked) return [];
                return nodesAllowedForReseller(
                  nodesQuery.data ?? (await nodesApi.list({ assignable: true })),
                  shopAllowedNodeIds,
                );
              }
        }
        loading={createMutation.isPending}
        onSubmit={async (values) => {
          await createMutation.mutateAsync({
            username: values.username,
            ...formValuesToUserPayload(values, "create"),
          });
          setCreateOpen(false);
        }}
      />

      {editingUser && (
        <UserFormDialog
          key={editingUser.id}
          open
          onOpenChange={(open) => {
            if (!open && editContext.generation === editingGeneration) {
              editContext.generation += 1;
              setEditingUser(null);
            }
          }}
          mode="edit"
          user={editingUser}
          nodesScopeKey={actorNodesScopeKey(
            isReseller,
            editingUser.reseller_id,
            editingCatalog,
          )}
          shopName={shopName ?? editingShopRow?.username ?? null}
          shopCatalog={editingCatalog}
          onRetryShopCatalog={retryShopCatalog}
          shopCatalogRetrying={resellersQuery.isFetching}
          loadNodes={
            isReseller
              ? () => resellersApi.meNodes()
              : async () => {
                  if (shopCatalogBlocksSubmit(editingCatalog)) return [];
                  return nodesAllowedForReseller(
                    nodesQuery.data ?? (await nodesApi.list({ assignable: true })),
                    editingShopRow?.allowed_node_ids,
                  );
                }
          }
          loading={updateMutation.isPending}
          resettingTraffic={
            resetTrafficMutation.isPending && resetTrafficMutation.variables === editingUser.id
          }
          onResetTraffic={async () => {
            setResetTrafficTarget(editingUser);
          }}
          onSubmit={async (values) => {
            const payload = formValuesToUserPayload(
              values,
              "edit",
              editingUser.data_limit_bytes,
            );
            await updateMutation.mutateAsync({
              id: editingUser.id,
              payload,
            });
            if (editContext.generation === editingGeneration) {
              editContext.generation += 1;
              setEditingUser(null);
            }
          }}
        />
      )}
    </div>
  );
}
