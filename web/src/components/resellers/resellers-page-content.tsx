"use client";

import { useMemo, useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, LayoutGrid, List, MoreHorizontal, Pencil, Plus, RotateCcw, Store, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { EmptyState } from "@/components/enterprise/empty-state";
import { ErrorState } from "@/components/enterprise/error-state";
import { PageHeader } from "@/components/enterprise/page-header";
import { ShellHeading } from "@/components/layout/shell-heading";
import { useI18n } from "@/components/providers/i18n-provider";
import { usePersistedViewMode } from "@/hooks/use-persisted-view-mode";
import { ApiError } from "@/lib/api/client";
import { nodesApi, resellersApi } from "@/lib/api/endpoints";
import { copyTextToClipboard } from "@/lib/copy-text";
import { waitForBulkActionJob, type BulkProgressState } from "@/lib/bulk-chunks";
import { BulkProgressBanner } from "@/components/users/bulk-progress-banner";
import { assignablePlacementNodes, nodeDisplayName } from "@/lib/node-utils";
import { ProtocolBadge } from "@/components/users/protocol-badge";
import { UserActiveToggle } from "@/components/users/user-active-toggle";
import { ResellerListCard } from "./reseller-list-card";
import { ResellerTable } from "./reseller-table";
import resellerCardStyles from "./reseller-list-card.module.css";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { PasswordInput } from "@/components/ui/password-input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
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
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { DialogSelect, DialogSelectGroup } from "@/components/ui/dropdown-select";
import { DisplayTimePreview } from "@/components/ui/display-time-preview";
import { QuantityWithUnit, UnitSegment } from "@/components/ui/unit-segment";
import {
  kbpsToSpeed,
  speedToApiPayload,
  MAX_SPEED_LIMIT_KBPS,
  type SpeedUnit,
} from "@/lib/speed-units";
import { fromDateInputValue, fromExpiryDays, toDateInputValue } from "@/lib/user-expiry";
import type { ResellerListItem, TieredSpeedConfig } from "@/types/api";
import { UserTieredSpeedSection, defaultTieredSpeedConfig, validateTieredSpeedConfig } from "@/components/speed-tiers/user-tiered-speed-section";
import shellStyles from "@/components/layout/panel-shell.module.css";
import userStyles from "@/components/users/users.module.css";

const PROTOCOLS = [
  { id: "openvpn", label: "OpenVPN" },
  { id: "wireguard", label: "WireGuard" },
  { id: "anyconnect", label: "AnyConnect" },
  { id: "l2tp", label: "L2TP/IPsec" },
] as const;

const BYTES_PER_GB = 1_000_000_000;

function parseTrafficPoolBytes(value: string): number | null | "invalid" {
  const trimmed = value.trim();
  if (!trimmed) return null;
  const num = Number(trimmed);
  if (!Number.isFinite(num) || num <= 0) return "invalid";
  return Math.round(num * BYTES_PER_GB);
}

function bytesToGb(value: number | null | undefined): string {
  if (!value) return "";
  return String(Math.round((value / BYTES_PER_GB) * 1000) / 1000);
}

function poolHasValue(value: string): boolean {
  return typeof parseTrafficPoolBytes(value) === "number";
}

type ResellerExpiryMode = "none" | "days" | "date";

interface ResellerFormState {
  username: string;
  password: string;
  maxUsers: string;
  trafficPoolGb: string;
  capAllocation: boolean;
  expiryMode: ResellerExpiryMode;
  expiryDays: string;
  expiresAt: string;
  expiryDirty: boolean;
  speedValue: string;
  speedUnit: SpeedUnit;
  allowTieredSpeed: boolean;
  tieredSpeed: TieredSpeedConfig;
  protocols: Record<string, boolean>;
  nodeIds: number[];
  note: string;
  isActive: boolean;
  panelPath: string;
  panelPort: string;
  subPath: string;
  subPort: string;
}

const emptyForm: ResellerFormState = {
  username: "",
  password: "",
  maxUsers: "",
  trafficPoolGb: "",
  capAllocation: false,
  expiryMode: "none",
  expiryDays: "",
  expiresAt: "",
  expiryDirty: false,
  speedValue: "",
  speedUnit: "mbps",
  allowTieredSpeed: false,
  tieredSpeed: defaultTieredSpeedConfig(null),
  protocols: { openvpn: false, wireguard: false, anyconnect: false, l2tp: false },
  nodeIds: [],
  note: "",
  isActive: true,
  panelPath: "",
  panelPort: "",
  subPath: "",
  subPort: "",
};

function parseSpeedLimitKbps(value: string, unit: SpeedUnit): number | null | "invalid" {
  const trimmed = value.trim();
  if (!trimmed) return null;
  const num = Number(trimmed);
  if (!Number.isFinite(num) || num <= 0) return "invalid";
  const kbps = speedToApiPayload(num, unit).speed_limit_kbps;
  if (kbps == null || kbps < 1 || kbps > MAX_SPEED_LIMIT_KBPS) return "invalid";
  return kbps;
}

function parseMaxUsers(value: string): number | null | "invalid" {
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (!/^\d+$/.test(trimmed)) return "invalid";
  const parsed = Number(trimmed);
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > 100_000) return "invalid";
  return parsed;
}

function FormSection({
  title,
  children,
}: {
  title: string;
  children: ReactNode;
}) {
  return (
    <section className={`${userStyles.formPanel} space-y-4`}>
      <h3 className="text-sm font-semibold tracking-tight">{title}</h3>
      <div className="space-y-4">{children}</div>
    </section>
  );
}

function resolveResellerExpiry(form: ResellerFormState): string | null | "invalid-days" | "invalid-date" {
  if (form.expiryMode === "none") return null;
  if (form.expiryMode === "days") {
    const trimmed = form.expiryDays.trim();
    if (!/^\d+$/.test(trimmed)) return "invalid-days";
    const days = Number(trimmed);
    return fromExpiryDays(days) ?? "invalid-days";
  }
  const date = form.expiresAt.trim();
  const today = toDateInputValue(new Date().toISOString());
  if (!date || date < today) return "invalid-date";
  return fromDateInputValue(date) ?? "invalid-date";
}

type RequiredField = "resellerUsername" | "resellerPassword" | "resellerProtocols" | "resellerPanelPort" | "resellerSubPort" | "resellerExpiryDays" | "resellerExpiresAt";

function requiredResellerFields(form: ResellerFormState, editing: boolean): Partial<Record<RequiredField, string>> {
  const issues: Partial<Record<RequiredField, string>> = {};
  if (!editing && !form.username.trim()) issues.resellerUsername = "resellers.usernameRequired";
  if (!editing && !form.password.trim()) issues.resellerPassword = "auth.passwordRequired";
  if (!editing || form.expiryDirty) {
    if (form.expiryMode === "days" && !form.expiryDays.trim()) issues.resellerExpiryDays = "resellers.expiryDaysRequired";
    if (form.expiryMode === "date" && !form.expiresAt.trim()) issues.resellerExpiresAt = "resellers.expiryDateRequired";
  }
  if (!PROTOCOLS.some(({ id }) => form.protocols[id])) issues.resellerProtocols = "users.form.validation.selectProtocol";
  if (!form.panelPort.trim()) issues.resellerPanelPort = "resellers.panelPortRequired";
  if (!form.subPort.trim()) issues.resellerSubPort = "resellers.subPortRequired";
  return issues;
}

export function ResellersPageContent() {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const { mode, setMode } = usePersistedViewMode("apadana:resellers-view", "grid");
  const [dialogOpen, setDialogOpen] = useState(false);
  const [checkedRequired, setCheckedRequired] = useState(false);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const [resetPoolTarget, setResetPoolTarget] = useState<ResellerListItem | null>(null);
  const [editing, setEditing] = useState<ResellerListItem | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<ResellerListItem | null>(null);
  const [deleteProgress, setDeleteProgress] = useState<BulkProgressState | null>(null);
  const [form, setForm] = useState<ResellerFormState>(emptyForm);
  const [subBreakOpen, setSubBreakOpen] = useState(false);

  const resellersQuery = useQuery({
    queryKey: ["resellers"],
    queryFn: resellersApi.list,
    staleTime: 30_000,
    refetchOnMount: true,
  });

  const nodesQuery = useQuery({
    queryKey: ["reseller-form-nodes"],
    queryFn: () => nodesApi.list({ assignable: true }),
    enabled: dialogOpen,
    staleTime: 120_000,
  });

  const httpsQuery = useQuery({
    queryKey: ["resellers", "https-status"],
    queryFn: resellersApi.httpsStatus,
    staleTime: 30_000,
    refetchOnMount: true,
  });
  const panelHttpsLocked = Boolean(httpsQuery.data?.panel_https_locked);

  const items = Array.isArray(resellersQuery.data) ? resellersQuery.data : [];
  const loading = resellersQuery.isLoading;
  const resellersMissingPort = panelHttpsLocked
    ? items.filter((item) => item.panel_port == null).map((item) => item.username)
    : [];

  const sortedNodes = useMemo(() => {
    const nodes = assignablePlacementNodes(nodesQuery.data ?? []);
    return [...nodes].sort((a, b) => nodeDisplayName(a).localeCompare(nodeDisplayName(b)));
  }, [nodesQuery.data]);

  const saveMutation = useMutation({
    mutationFn: async () => {
      const allowedProtocols = PROTOCOLS.filter((p) => form.protocols[p.id]).map((p) => p.id);
      if (allowedProtocols.length === 0) {
        throw new Error(t("users.form.validation.selectProtocol"));
      }
      const trafficPoolBytes = parseTrafficPoolBytes(form.trafficPoolGb);
      const maxUsers = parseMaxUsers(form.maxUsers);
      if (maxUsers === "invalid") {
        throw new Error(t("resellers.invalidMaxUsers"));
      }
      if (trafficPoolBytes === "invalid") {
        throw new Error(t("resellers.invalidTrafficPool"));
      }
      const capAllocation = Boolean(form.capAllocation && trafficPoolBytes);
      if (form.capAllocation && !trafficPoolBytes) {
        throw new Error(t("resellers.capAllocationRequiresPool"));
      }
      const expiresAt = editing && !form.expiryDirty ? undefined : resolveResellerExpiry(form);
      if (expiresAt === "invalid-days") {
        throw new Error(t("resellers.invalidExpiryDays"));
      }
      if (expiresAt === "invalid-date") {
        throw new Error(t("resellers.invalidExpiry"));
      }
      const speedLimitKbps = parseSpeedLimitKbps(form.speedValue, form.speedUnit);
      if (speedLimitKbps === "invalid") {
        throw new Error(t("resellers.invalidSpeedLimit"));
      }
      const maxTierMbps = speedLimitKbps != null && speedLimitKbps > 0 ? Math.floor(speedLimitKbps / 1000) : null;
      const tierErr = validateTieredSpeedConfig(form.tieredSpeed, maxTierMbps);
      if (tierErr === "non_decreasing_speed") {
        throw new Error(t("tieredSpeed.decreasingError"));
      }
      if (tierErr === "exceeds_max_speed") {
        throw new Error(t("tieredSpeed.exceedsMaxSpeedError", { max: maxTierMbps ?? 0 }));
      }
      if (tierErr) {
        throw new Error(t("tieredSpeed.invalidTiersError"));
      }
      const tieredPayload: TieredSpeedConfig = form.tieredSpeed.enabled
        ? { ...form.tieredSpeed, tiers: [...form.tieredSpeed.tiers].sort((a, b) => a.threshold - b.threshold) }
        : { ...form.tieredSpeed, enabled: false };
      if (!form.panelPort.trim() || !form.subPort.trim() || form.panelPort.trim() === form.subPort.trim()) {
        throw new Error(t("resellers.portsRequired"));
      }
      if (panelHttpsLocked && !form.panelPort.trim()) {
        throw new Error(t("resellers.panelPortRequiredHttps"));
      }
      if (capAllocation && editing && typeof trafficPoolBytes === "number") {
        const enablingCap = !editing.cap_allocation;
        if (enablingCap && (editing.stats.unlimited_user_count ?? 0) > 0) {
          throw new Error(t("resellers.capAllocationUnlimitedUsers"));
        }
        if (editing.stats.allocated_bytes > trafficPoolBytes) {
          throw new Error(t("resellers.poolBelowAllocated"));
        }
      }

      if (editing) {
        const clearingPool =
          editing.traffic_pool_bytes != null && !form.trafficPoolGb.trim();
        return resellersApi.update(editing.admin_id, {
          max_users: maxUsers,
          clear_traffic_pool: clearingPool,
          traffic_pool_bytes: clearingPool ? undefined : trafficPoolBytes ?? null,
          cap_allocation: capAllocation,
          expires_at: expiresAt,
          clear_expires_at: expiresAt === undefined ? undefined : expiresAt === null,
          speed_limit_kbps: speedLimitKbps,
          clear_speed_limit: speedLimitKbps == null,
          allow_tiered_speed: form.allowTieredSpeed,
          tiered_speed: tieredPayload,
          allowed_protocols: allowedProtocols,
          allowed_node_ids: form.nodeIds,
          note: form.note.trim(),
          is_active: form.isActive,
          new_password: form.password || undefined,
          panel_path_prefix: form.panelPath.trim(),
          panel_port: form.panelPort.trim() ? Number(form.panelPort) : null,
          clear_panel_port: !form.panelPort.trim(),
          sub_path_prefix: form.subPath.trim(),
          sub_port: form.subPort.trim() ? Number(form.subPort) : null,
          clear_sub_port: !form.subPort.trim(),
        });
      }

      if (!form.username.trim() || !form.password) {
        throw new Error(t("resellers.credentialsRequired"));
      }
      return resellersApi.create({
        username: form.username.trim(),
        password: form.password,
        max_users: maxUsers,
        traffic_pool_bytes: trafficPoolBytes,
        cap_allocation: capAllocation,
        expires_at: expiresAt,
        speed_limit_kbps: speedLimitKbps,
        allow_tiered_speed: form.allowTieredSpeed,
        tiered_speed: tieredPayload,
        allowed_protocols: allowedProtocols,
        allowed_node_ids: form.nodeIds,
        note: form.note.trim(),
        panel_path_prefix: form.panelPath.trim(),
        panel_port: form.panelPort.trim() ? Number(form.panelPort) : null,
        sub_path_prefix: form.subPath.trim(),
        sub_port: form.subPort.trim() ? Number(form.subPort) : null,
      });
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["resellers"] });
      toast.success(editing ? t("resellers.toasts.updateSuccess") : t("resellers.toasts.createSuccess"));
      setDialogOpen(false);
    },
    onError: (err: Error) => {
      const code = err instanceof ApiError ? err.code : "";
      toast.error(
        code.includes("username already taken")
          ? t("resellers.usernameTaken")
          : err instanceof ApiError && !code.includes("could not create reseller")
            ? err.message
            : t("resellers.toasts.saveError"),
      );
    },
  });

  const deleteMutation = useMutation({
    mutationFn: async (adminId: number) => {
      const started = await resellersApi.delete(adminId);
      const job = await waitForBulkActionJob(
        started.job_id,
        started.target_count,
        t("resellers.deleteProgress"),
        async (id) => {
          const status = await resellersApi.deleteJob(id);
          return {
            status: status.status,
            target_count: status.target_count,
            processed_count: status.processed_count,
            failed_count: status.failed_count,
            errors: status.error_message ? [{ message: status.error_message }] : [],
          };
        },
        setDeleteProgress,
      );
      if (job.status !== "completed") {
        throw new Error(job.errors?.[0]?.message || t("resellers.toasts.deleteError"));
      }
      return job;
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["resellers"] });
      void queryClient.invalidateQueries({ queryKey: ["users"] });
      toast.success(t("resellers.toasts.deleteSuccess"));
      setDeleteOpen(false);
      if (editing?.admin_id === deleteTarget?.admin_id) {
        setDialogOpen(false);
        setEditing(null);
      }
      setDeleteTarget(null);
    },
    onError: (err: Error) => {
      void queryClient.invalidateQueries({ queryKey: ["resellers"] });
      void queryClient.invalidateQueries({ queryKey: ["users"] });
      toast.error(err instanceof ApiError ? err.message : err.message || t("resellers.toasts.deleteError"), {
        duration: 12_000,
      });
    },
    onSettled: () => {
      setDeleteProgress(null);
    },
  });

  const resetPoolMutation = useMutation({
    mutationFn: (adminId: number) => resellersApi.resetTrafficPool(adminId),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["resellers"] });
      toast.success(t("resellers.toasts.resetPoolSuccess"));
    },
    onError: (err: Error) => {
      toast.error(err instanceof ApiError ? err.message : t("resellers.toasts.resetPoolError"));
    },
  });

  const busy =
    saveMutation.isPending || deleteMutation.isPending || resetPoolMutation.isPending;

  function copyResellerAddress(address: string) {
    void copyTextToClipboard(address).then(
      () => toast.success(t("resellers.copyAddress")),
      () => toast.error(t("errors.requestFailed")),
    );
  }

  function openCreate() {
    setCheckedRequired(false);
    setEditing(null);
    setForm(emptyForm);
    setDialogOpen(true);
  }

  function openEdit(item: ResellerListItem) {
    setCheckedRequired(false);
    setEditing(item);
    const protocols: Record<string, boolean> = {
      openvpn: false,
      wireguard: false,
      anyconnect: false,
      l2tp: false,
    };
    for (const key of item.allowed_protocols) {
      protocols[key] = true;
    }
    const fromKbps = kbpsToSpeed(item.speed_limit_kbps);
    setForm({
      username: item.username,
      password: "",
      maxUsers: item.max_users == null ? "" : String(item.max_users),
      trafficPoolGb: bytesToGb(item.traffic_pool_bytes),
      capAllocation: Boolean(item.cap_allocation),
      expiryMode: item.expires_at ? "date" : "none",
      expiryDays: "",
      expiresAt: toDateInputValue(item.expires_at),
      expiryDirty: false,
      speedValue: fromKbps.value == null ? "" : String(fromKbps.value),
      speedUnit: fromKbps.unit,
      allowTieredSpeed: Boolean(item.allow_tiered_speed),
      tieredSpeed: defaultTieredSpeedConfig(item.tiered_speed),
      protocols,
      nodeIds: [...item.allowed_node_ids],
      note: item.note ?? "",
      isActive: item.is_active,
      panelPath: item.panel_path_prefix ?? "",
      panelPort: item.panel_port == null ? "" : String(item.panel_port),
      subPath: item.sub_path_prefix ?? "",
      subPort: item.sub_port == null ? "" : String(item.sub_port),
    });
    setDialogOpen(true);
  }

  function openDelete(item: ResellerListItem) {
    setDeleteTarget(item);
    setDeleteOpen(true);
  }

  async function resetTrafficPool(item: ResellerListItem) {
    await resetPoolMutation.mutateAsync(item.admin_id);
    setResetPoolTarget(null);
  }

  function toggleNode(nodeId: number, checked: boolean) {
    setForm((f) => ({
      ...f,
      nodeIds: checked ? [...f.nodeIds, nodeId] : f.nodeIds.filter((id) => id !== nodeId),
    }));
  }

  const requiredIssues = requiredResellerFields(form, editing != null);

  function fieldIssueProps(id: RequiredField) {
    const hasError = checkedRequired && Boolean(requiredIssues[id]);
    return { "aria-invalid": hasError || undefined, "aria-describedby": hasError ? `${id}-error` : undefined };
  }

  function fieldIssue(id: RequiredField) {
    const key = checkedRequired && requiredIssues[id];
    return key ? <p id={`${id}-error`} className="text-xs text-destructive" role="alert">{t(key)}</p> : null;
  }

  async function save() {
    setCheckedRequired(true);
    const firstError = Object.keys(requiredIssues)[0];
    if (firstError) {
      if (typeof document !== "undefined") document.getElementById(firstError)?.focus();
      return;
    }
    if (editing) {
      const subChanged =
        form.subPath.trim().toLowerCase() !== (editing.sub_path_prefix || "").toLowerCase();
      if (subChanged && (editing.stats.user_count ?? 0) > 0) {
        setSubBreakOpen(true);
        return;
      }
    }
    await saveMutation.mutateAsync();
  }

  async function confirmDelete() {
    if (!deleteTarget) return;
    await deleteMutation.mutateAsync(deleteTarget.admin_id).catch(() => undefined);
  }

  function renderRowActions(item: ResellerListItem) {
    return (
      <>
        <UserActiveToggle
          active={item.is_active && !item.expired}
          disabled={busy || item.expired}
          onToggle={(next) => {
            void resellersApi.update(item.admin_id, { is_active: next }).then(
              async () => {
                toast.success(t("go.accepted"));
                await queryClient.invalidateQueries({ queryKey: ["resellers"] });
              },
              (error: unknown) => toast.error(error instanceof ApiError ? error.message : t("errors.requestFailed")),
            );
          }}
        />
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button type="button" size="icon" variant="secondary" aria-label={t("users.rowActions.more")}>
              <MoreHorizontal className="h-4 w-4" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent className={`apd-neo-tokens ${shellStyles.dialog} ${userStyles.rowMenu}`} align="end">
            <DropdownMenuItem
              disabled={!item.panel_login_url}
              onSelect={() => { if (item.panel_login_url) copyResellerAddress(item.panel_login_url); }}
            >
              <Copy className="h-4 w-4" />
              {t("resellers.copyAddress")}
            </DropdownMenuItem>
            <DropdownMenuItem disabled={!item.traffic_pool_bytes || busy} onSelect={() => setResetPoolTarget(item)}>
              <RotateCcw className="h-4 w-4" />
              {t("resellers.resetPool")}
            </DropdownMenuItem>
            <DropdownMenuItem onSelect={() => openEdit(item)}>
              <Pencil className="h-4 w-4" />
              {t("resellers.edit")}
            </DropdownMenuItem>
            <DropdownMenuItem className="text-destructive" onSelect={() => openDelete(item)}>
              <Trash2 className="h-4 w-4" />
              {t("resellers.deleteReseller")}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </>
    );
  }

  const deleteUserCount = deleteTarget?.stats.user_count ?? 0;

  return (
    <div className={userStyles.users}>
      <ShellHeading>
        <PageHeader title={t("resellers.title")} description={t("resellers.description")} />
      </ShellHeading>
      <div className={userStyles.pageActions}>
        <Button onClick={openCreate}>
          <Plus className="h-4 w-4" />
          {t("resellers.create")}
        </Button>
        <div className="flex gap-1">
          <Button variant={mode === "grid" ? "secondary" : "ghost"} size="sm" type="button" onClick={() => setMode("grid")} aria-pressed={mode === "grid"} aria-label={t("common.gridView")}>
            <LayoutGrid className="h-4 w-4" />
          </Button>
          <Button variant={mode === "table" ? "secondary" : "ghost"} size="sm" type="button" onClick={() => setMode("table")} aria-pressed={mode === "table"} aria-label={t("common.tableView")}>
            <List className="h-4 w-4" />
          </Button>
        </div>
      </div>

      <Card className="enterprise-card overflow-hidden">
        <CardContent className="space-y-4 px-3 pt-4 sm:px-6 sm:pt-6" data-users-list-content>
          {resellersMissingPort.length > 0 ? (
            <p className={`${userStyles.formPanel} text-sm text-muted-foreground`}>
              {t("resellers.missingPortHttpsBanner", { names: resellersMissingPort.join(", ") })}
            </p>
          ) : null}
          {loading ? (
            <p className="text-sm text-muted-foreground">{t("common.loading")}</p>
          ) : resellersQuery.isError ? (
            <ErrorState message={t("resellers.loadError")} onRetry={() => void resellersQuery.refetch()} />
          ) : items.length === 0 ? (
            <EmptyState
              icon={Store}
              title={t("resellers.noResellersTitle")}
              description={t("resellers.noResellersDesc")}
              action={
                <Button data-panel-primary-emphasis onClick={openCreate}>
                  <Plus className="h-4 w-4" />
                  {t("resellers.create")}
                </Button>
              }
            />
          ) : mode === "grid" ? (
            <div className={resellerCardStyles.cards} data-view="grid">
              {items.map((item) => <ResellerListCard key={item.id} item={item} actions={renderRowActions(item)} />)}
            </div>
          ) : (
            <ResellerTable items={items} renderActions={renderRowActions} />
          )}
        </CardContent>
      </Card>

      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent data-users-modal="form" className={`apd-neo-tokens min-h-0 overflow-hidden ${shellStyles.dialog} ${userStyles.dialog}`}>
          <DialogHeader className={userStyles.dialogHeader}>
            <DialogTitle>{editing ? t("resellers.edit") : t("resellers.create")}</DialogTitle>
            <DialogDescription className="sr-only">
              {editing ? t("resellers.edit") : t("resellers.create")}
            </DialogDescription>
          </DialogHeader>
          <DialogSelectGroup>
            <div className={`${userStyles.dialogBody} grid gap-4`}>
              <FormSection title={t("resellers.account")}>
                {!editing ? (
                  <div className="grid gap-3">
                    <div className="space-y-2">
                      <Label htmlFor="resellerUsername">{t("auth.username")}</Label>
                      <Input
                        id="resellerUsername"
                        {...fieldIssueProps("resellerUsername")}
                        aria-required="true"
                        value={form.username}
                        onChange={(e) => setForm((f) => ({ ...f, username: e.target.value }))}
                      />
                      {fieldIssue("resellerUsername")}
                      <p className="text-xs text-muted-foreground">{t("resellers.usernameHint")}</p>
                    </div>
                    <div className="space-y-2">
                      <Label htmlFor="resellerPassword">{t("auth.password")}</Label>
                      <PasswordInput
                        id="resellerPassword"
                        {...fieldIssueProps("resellerPassword")}
                        aria-required="true"
                        type="password"
                        value={form.password}
                        onChange={(e) => setForm((f) => ({ ...f, password: e.target.value }))}
                      />
                      {fieldIssue("resellerPassword")}
                      <p className="text-xs text-muted-foreground">{t("resellers.passwordHint")}</p>
                    </div>
                  </div>
                ) : (
                  <div className="space-y-3">
                    <div className="rounded-md border border-border/60 bg-card px-3 py-2">
                      <p className="text-xs text-muted-foreground">{t("auth.username")}</p>
                      <p className="user-name font-medium">{form.username}</p>
                    </div>
                    {editing.panel_login_url ? (
                      <div className="grid gap-1">
                        <p className="text-xs text-muted-foreground">{t("resellers.address")}</p>
                        <bdi className="block break-all font-mono text-xs" dir="ltr">{editing.panel_login_url}</bdi>
                        <Button type="button" size="sm" variant="ghost" className="justify-self-start" onClick={() => copyResellerAddress(editing.panel_login_url!)}>
                          <Copy className="h-4 w-4" aria-hidden="true" />
                          {t("resellers.copyAddress")}
                        </Button>
                      </div>
                    ) : null}
                    <div className="space-y-2">
                      <Label htmlFor="resellerNewPassword">{t("resellers.newPasswordOptional")}</Label>
                      <PasswordInput
                        id="resellerNewPassword"
                        type="password"
                        value={form.password}
                        onChange={(e) => setForm((f) => ({ ...f, password: e.target.value }))}
                      />
                    </div>
                  </div>
                )}
              </FormSection>

              <FormSection title={t("resellers.limits")}>
                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="space-y-2">
                    <Label htmlFor="maxUsers">{t("resellers.maxUsers")}</Label>
                    <Input
                      id="maxUsers"
                      inputMode="numeric"
                      placeholder={t("users.form.unlimitedPlaceholder")}
                      value={form.maxUsers}
                      onChange={(e) => setForm((f) => ({ ...f, maxUsers: e.target.value }))}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="trafficPool">{t("resellers.trafficPoolGb")}</Label>
                    <Input
                      id="trafficPool"
                      inputMode="decimal"
                      placeholder={t("users.form.unlimitedPlaceholder")}
                      value={form.trafficPoolGb}
                      onChange={(e) => {
                        const trafficPoolGb = e.target.value;
                        setForm((f) => ({
                          ...f,
                          trafficPoolGb,
                          capAllocation: poolHasValue(trafficPoolGb) ? f.capAllocation : false,
                        }));
                      }}
                    />
                  </div>
                </div>
                <label
                  className={`flex items-start gap-2 rounded-md border border-border/50 bg-card px-3 py-2 text-sm ${
                    poolHasValue(form.trafficPoolGb) ? "" : "opacity-60"
                  }`}
                >
                  <Checkbox
                    className="mt-0.5"
                    disabled={!poolHasValue(form.trafficPoolGb)}
                    checked={form.capAllocation}
                    onCheckedChange={(checked) =>
                      setForm((f) => ({ ...f, capAllocation: Boolean(checked) }))
                    }
                  />
                  <span className="font-medium">{t("resellers.capAllocation")}</span>
                </label>
                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="space-y-2">
                    <Label htmlFor="resellerExpiryMode">{t("resellers.expiresAt")}</Label>
                    <DialogSelect
                      id="resellerExpiryMode"
                      portalled={false}
                      value={form.expiryMode}
                      options={[
                        { value: "none", label: t("resellers.expiryNone") },
                        { value: "days", label: t("resellers.expiryDays") },
                        { value: "date", label: t("resellers.expiryDate") },
                      ]}
                      onValueChange={(v) =>
                        setForm((f) => ({ ...f, expiryMode: v as ResellerExpiryMode, expiryDirty: true }))
                      }
                    />
                    {form.expiryMode === "days" ? (
                      <>
                        <Input
                          id="resellerExpiryDays"
                          aria-label={t("resellers.expiryDaysLabel")}
                          {...fieldIssueProps("resellerExpiryDays")}
                          aria-required="true"
                          inputMode="numeric"
                          placeholder={t("resellers.expiryDaysLabel")}
                          value={form.expiryDays}
                          onChange={(e) => setForm((f) => ({ ...f, expiryDays: e.target.value, expiryDirty: true }))}
                        />
                        {fieldIssue("resellerExpiryDays")}
                      </>
                    ) : null}
                    {form.expiryMode === "date" ? (
                      <>
                        <Input
                          id="resellerExpiresAt"
                          aria-label={t("resellers.expiryDate")}
                          {...fieldIssueProps("resellerExpiresAt")}
                          aria-required="true"
                          type="date"
                          value={form.expiresAt}
                          onChange={(e) => setForm((f) => ({ ...f, expiresAt: e.target.value, expiryDirty: true }))}
                        />
                        {fieldIssue("resellerExpiresAt")}
                        <DisplayTimePreview value={form.expiresAt} dateOnly />
                        <p className="text-xs text-muted-foreground">{t("resellers.expiresAtDateHint")}</p>
                      </>
                    ) : null}
                  </div>
                  <div className="space-y-2 sm:col-span-2">
                    <Label htmlFor="resellerSpeedLimit">{t("resellers.speedLimit")}</Label>
                    <QuantityWithUnit
                      unit={
                        <UnitSegment
                          ariaLabel={t("units.speedUnit")}
                          value={form.speedUnit}
                          onChange={(v) => setForm((f) => ({ ...f, speedUnit: v }))}
                          options={[
                            { value: "mbps", label: t("units.mbpsShort") },
                            { value: "kbps", label: t("units.kbpsShort") },
                          ]}
                        />
                      }
                    >
                      <Input
                        id="resellerSpeedLimit"
                        inputMode="decimal"
                        autoComplete="off"
                        enterKeyHint="done"
                        placeholder={t("users.form.unlimitedPlaceholder")}
                        value={form.speedValue}
                        onChange={(e) => setForm((f) => ({ ...f, speedValue: e.target.value }))}
                      />
                    </QuantityWithUnit>
                    <p className="text-xs text-muted-foreground">{t("resellers.speedLimitHint")}</p>
                  </div>
                  <div className="sm:col-span-2 flex items-start justify-between gap-3 border-t border-border pt-4 mt-1">
                    <div className="space-y-0.5">
                      <Label htmlFor="resellerAllowTieredSpeed" className="text-sm font-semibold">{t("resellers.allowTieredSpeed")}</Label>
                      <p className="text-xs text-muted-foreground">{t("resellers.allowTieredSpeedHint")}</p>
                    </div>
                    <Switch
                      id="resellerAllowTieredSpeed"
                      checked={form.allowTieredSpeed}
                      onCheckedChange={(checked) => setForm((f) => ({ ...f, allowTieredSpeed: checked }))}
                    />
                  </div>
                  <UserTieredSpeedSection
                    value={form.tieredSpeed}
                    hasFiniteVolume={true}
                    open={dialogOpen}
                    switchId="reseller_tiered_speed_enabled"
                    title={t("resellers.enforcedTieredSpeed")}
                    subtitle={t("resellers.enforcedTieredSpeedHint")}
                    maxSpeedMbps={(() => {
                      const parsed = parseSpeedLimitKbps(form.speedValue, form.speedUnit);
                      return typeof parsed === "number" && parsed > 0 ? Math.floor(parsed / 1000) : null;
                    })()}
                    onChange={(next) => setForm((f) => ({ ...f, tieredSpeed: next }))}
                  />
                </div>
              </FormSection>

              <FormSection title={t("resellers.protocols")}>
                <div className="grid grid-cols-2 gap-2" role="group" aria-label={t("resellers.protocols")} {...fieldIssueProps("resellerProtocols")}>
                  {PROTOCOLS.map((protocol) => (
                    <label
                      key={protocol.id}
                      className="flex items-center gap-2 rounded-md border border-border/50 bg-card px-2 py-2 text-sm"
                    >
                      <Checkbox
                        id={protocol.id === PROTOCOLS[0].id ? "resellerProtocols" : undefined}
                        checked={form.protocols[protocol.id]}
                        onCheckedChange={(checked) =>
                          setForm((f) => ({
                            ...f,
                            protocols: { ...f.protocols, [protocol.id]: Boolean(checked) },
                          }))
                        }
                      />
                      <ProtocolBadge protocol={protocol.id} />
                    </label>
                  ))}
                </div>
                {fieldIssue("resellerProtocols")}
              </FormSection>

              <FormSection title={t("resellers.nodes")}>
                {sortedNodes.length === 0 ? (
                  <p className="text-sm text-muted-foreground">{t("users.bulkDialog.noNodes")}</p>
                ) : (
                  <div className="max-h-44 space-y-2 overflow-y-auto rounded-md border border-border/50 bg-card p-3">
                    {sortedNodes.map((node) => (
                      <label
                        key={node.id}
                        className="flex items-center gap-2 rounded-md px-1 py-1 text-sm hover:bg-muted/40"
                      >
                        <Checkbox
                          checked={form.nodeIds.includes(node.id)}
                          onCheckedChange={(checked) => toggleNode(node.id, Boolean(checked))}
                        />
                        <span className="font-medium">
                          {nodeDisplayName(node)}
                          {node.is_panel_host ? ` ${t("users.form.panelHost")}` : ""}
                        </span>
                        {!node.is_panel_host && node.region ? (
                          <span className="text-xs text-muted-foreground">({node.region})</span>
                        ) : null}
                      </label>
                    ))}
                  </div>
                )}
              </FormSection>

              <FormSection title={t("resellers.note")}>
                <Input
                  id="resellerNote"
                  value={form.note}
                  onChange={(e) => setForm((f) => ({ ...f, note: e.target.value }))}
                />
              </FormSection>

              <FormSection title={t("resellers.endpoints")}>
                <p className="text-xs text-muted-foreground">{t("resellers.endpointsDesc")}</p>
                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="space-y-1">
                    <Label htmlFor="resellerPanelPath">{t("resellers.panelPath")}</Label>
                    <Input
                      id="resellerPanelPath"
                      value={form.panelPath}
                      onChange={(e) => setForm((f) => ({ ...f, panelPath: e.target.value }))}
                    />
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="resellerPanelPort">{t("resellers.panelPort")}</Label>
                    <Input
                      id="resellerPanelPort"
                      {...fieldIssueProps("resellerPanelPort")}
                      aria-required="true"
                      required
                      inputMode="numeric"
                      value={form.panelPort}
                      onChange={(e) => setForm((f) => ({ ...f, panelPort: e.target.value }))}
                      placeholder={t("resellers.portPlaceholderRequired")}
                    />
                    {fieldIssue("resellerPanelPort")}
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="resellerSubPath">{t("resellers.subPath")}</Label>
                    <Input
                      id="resellerSubPath"
                      value={form.subPath}
                      onChange={(e) => setForm((f) => ({ ...f, subPath: e.target.value }))}
                    />
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="resellerSubPort">{t("resellers.subPort")}</Label>
                    <Input
                      id="resellerSubPort"
                      {...fieldIssueProps("resellerSubPort")}
                      aria-required="true"
                      required
                      inputMode="numeric"
                      value={form.subPort}
                      onChange={(e) => setForm((f) => ({ ...f, subPort: e.target.value }))}
                      placeholder={t("resellers.portPlaceholderRequired")}
                    />
                    {fieldIssue("resellerSubPort")}
                  </div>
                </div>
              </FormSection>

              {editing ? (
                <div className="flex items-center justify-between rounded-lg border border-border/60 bg-muted/20 px-4 py-3">
                  <div>
                    <Label htmlFor="resellerActive">{t("users.form.accountActive")}</Label>
                  </div>
                  <Switch
                    id="resellerActive"
                    checked={form.isActive}
                    onCheckedChange={(checked) => setForm((f) => ({ ...f, isActive: checked }))}
                  />
                </div>
              ) : null}
            </div>
          </DialogSelectGroup>

          <div className={userStyles.dialogActions}>
            <Button type="button" variant="outline" onClick={() => setDialogOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button type="button" data-panel-primary-emphasis disabled={busy} onClick={() => void save()}>
              {busy ? t("users.form.saving") : editing ? t("resellers.saveChanges") : t("resellers.create")}
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      <AlertDialog open={subBreakOpen} onOpenChange={setSubBreakOpen}>
        <AlertDialogContent className={`apd-neo-tokens ${shellStyles.dialog}`}>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("resellers.subLinkBreaksTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("resellers.subLinkBreaks", { count: editing?.stats.user_count ?? 0 })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                setSubBreakOpen(false);
                void saveMutation.mutateAsync();
              }}
            >
              {t("resellers.saveChanges")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog
        open={deleteOpen}
        onOpenChange={(open) => {
          if (deleteMutation.isPending) return;
          setDeleteOpen(open);
        }}
      >
        <AlertDialogContent className={`apd-neo-tokens ${shellStyles.dialog}`}>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("resellers.deleteTitle", { username: deleteTarget?.username ?? "" })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {deleteUserCount > 0
                ? t("resellers.deleteDescWithUsers", { count: deleteUserCount })
                : t("resellers.deleteDescEmpty")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          {deleteProgress ? <BulkProgressBanner progress={deleteProgress} /> : null}
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busy}>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={busy}
              onClick={(e) => {
                e.preventDefault();
                void confirmDelete();
              }}
            >
              {deleteMutation.isPending
                ? t("resellers.deleting")
                : deleteUserCount > 0
                  ? t("resellers.deleteWithUsers")
                  : t("common.delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog
        open={resetPoolTarget != null}
        onOpenChange={(open) => !open && setResetPoolTarget(null)}
      >
        <AlertDialogContent className={`apd-neo-tokens ${shellStyles.dialog}`}>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t("resellers.resetPoolTitle", { username: resetPoolTarget?.username ?? "" })}
            </AlertDialogTitle>
            <AlertDialogDescription>{t("resellers.resetPoolDesc")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busy}>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              disabled={busy || !resetPoolTarget}
              onClick={(e) => {
                e.preventDefault();
                if (resetPoolTarget) void resetTrafficPool(resetPoolTarget);
              }}
            >
              {busy ? t("resellers.resetting") : t("resellers.resetPool")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
