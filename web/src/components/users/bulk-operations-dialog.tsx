"use client";

import shellStyles from "@/components/layout/panel-shell.module.css";
import styles from "./users.module.css";
import { useEffect, useMemo, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Bookmark,
  CalendarPlus,
  Gauge,
  Layers,
  ListPlus,
  Power,
  PowerOff,
  RefreshCw,
  Trash2,
  Users,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useI18n } from "@/components/providers/i18n-provider";
import { DialogSelect, DialogSelectGroup } from "@/components/ui/dropdown-select";
import { QuantityWithUnit, UnitSegment } from "@/components/ui/unit-segment";
import { usersApi } from "@/lib/api/endpoints";
import { ApiError } from "@/lib/api/client";
import { protocolLabel } from "@/lib/protocol-labels";
import {
  isResellerProtocolAllowed,
  resolveActorProtocolCatalog,
  shopCatalogBlocksSubmit,
  unrestrictedShopCatalog,
  type OwnerShopCatalog,
} from "@/lib/reseller-scope";
import { ShopCatalogStatus } from "@/components/users/shop-catalog-status";
import { useResellerScope } from "@/hooks/use-reseller-scope";
import {
  formatSpeedLimit,
  speedToApiPayload,
  kbpsToSpeed,
  MAX_SPEED_LIMIT_KBPS,
  type SpeedUnit,
} from "@/lib/speed-units";
import { bytesToVolume, volumeToApiPayload, volumeToBytes, type VolumeUnit } from "@/lib/volume-units";
import { formatBytes } from "@/lib/utils";
import { BULK_CREATE_MAX, BULK_SELECTED_MAX } from "@/lib/bulk-limits";
import {
  BULK_PROGRESS_CHUNK,
  bulkCreatePoolExhausted,
  bulkJobAccountedFailed,
  runBulkActionChunks,
  waitForBulkActionJob,
  type BulkProgressState,
  bulkText,
} from "@/lib/bulk-chunks";
import { BulkProgressBanner } from "@/components/users/bulk-progress-banner";
import type { BulkUserAction, BulkUserScope, BulkUserTemplate, Node } from "@/types/api";

type CreateMode = "range" | "list";
type DialogTab = "create" | "modify";

function BulkFieldSelect<T extends string>({
  id,
  value,
  onValueChange,
  options,
  className,
}: {
  id?: string;
  value: T;
  onValueChange: (value: T) => void;
  options: readonly { value: T; label: string }[];
  className?: string;
}) {
  return (
    <DialogSelect
      id={id}
      className={className}
      value={value}
      onValueChange={(v) => onValueChange(v as T)}
      options={options}
    />
  );
}

const SCOPE_OPTION_KEYS: {
  value: BulkUserScope;
  labelKey: string;
  descKey: string;
  shopDescKey: string;
}[] = [
  {
    value: "selected",
    labelKey: "users.bulkDialog.scopeSelected",
    descKey: "users.bulkDialog.scopeSelectedDesc",
    shopDescKey: "users.bulkDialog.scopeSelectedDesc",
  },
  {
    value: "expired",
    labelKey: "users.bulkDialog.scopeExpired",
    descKey: "users.bulkDialog.scopeExpiredDesc",
    shopDescKey: "users.bulkDialog.scopeExpiredDescShop",
  },
  {
    value: "disabled",
    labelKey: "users.bulkDialog.scopeDisabled",
    descKey: "users.bulkDialog.scopeDisabledDesc",
    shopDescKey: "users.bulkDialog.scopeDisabledDescShop",
  },
  {
    value: "active",
    labelKey: "users.bulkDialog.scopeActive",
    descKey: "users.bulkDialog.scopeActiveDesc",
    shopDescKey: "users.bulkDialog.scopeActiveDescShop",
  },
  {
    value: "all",
    labelKey: "users.bulkDialog.scopeAll",
    descKey: "users.bulkDialog.scopeAllDesc",
    shopDescKey: "users.bulkDialog.scopeAllDescShop",
  },
];

const ACTION_OPTION_KEYS: {
  value: BulkUserAction;
  labelKey: string;
  icon: typeof Power;
  destructive?: boolean;
  needsConfirm?: boolean;
  needsDays?: boolean;
  needsVolume?: boolean;
}[] = [
  { value: "enable", labelKey: "users.bulkDialog.actionEnable", icon: Power },
  { value: "disable", labelKey: "users.bulkDialog.actionDisable", icon: PowerOff },
  { value: "extend_expiry_days", labelKey: "users.bulkDialog.actionExtendExpiry", icon: CalendarPlus, needsDays: true },
  { value: "set_expiry_days", labelKey: "users.bulkDialog.actionSetExpiry", icon: CalendarPlus, needsDays: true },
  { value: "add_data_limit_gb", labelKey: "users.bulkDialog.actionAddVolume", icon: Gauge, needsVolume: true },
  { value: "set_data_limit_gb", labelKey: "users.bulkDialog.actionSetVolume", icon: Gauge, needsVolume: true },
  { value: "reset_traffic", labelKey: "users.bulkDialog.actionResetTraffic", icon: RefreshCw, needsConfirm: true },
  { value: "resync", labelKey: "users.bulkDialog.actionResync", icon: RefreshCw },
  { value: "delete", labelKey: "users.bulkDialog.actionDelete", icon: Trash2, destructive: true },
];

function formatBulkError(error: unknown, timeoutMsg: string, failedMsg: string): string {
  if (error instanceof ApiError) {
    if (error.status === 0 && error.code === "timed out") {
      return timeoutMsg;
    }
    return error.message;
  }
  if (error instanceof Error) return error.message;
  return failedMsg;
}

function bulkActionSuccessMessage(
  action: BulkUserAction,
  processed: number,
  failed: number,
  warnings: string[],
  t: (key: string, vars?: Record<string, string | number>) => string,
): string {
  if (action === "delete") {
    if (failed > 0) return t("users.toasts.deletePartial", { processed, failed });
    if (warnings.length > 0) return t("users.toasts.deletedFromPanel", { count: processed });
    return t("users.toasts.deletedCount", { count: processed });
  }
  if (failed > 0) return t("users.bulkDialog.updatedPartial", { processed, failed });
  return t("users.bulkDialog.updatedCount", { count: processed });
}

function defaultBulkScope(selectedUserIds: number[]): BulkUserScope {
  return selectedUserIds.length > 0 ? "selected" : "active";
}

function parseUsernameList(text: string): string[] {
  return text
    .split(/[\n,;]+/)
    .map((line) => line.trim())
    .filter(Boolean);
}

function applyTemplateToForm(
  template: BulkUserTemplate,
  allowedProtocols: string[] | null,
  setters: {
    setOpenvpn: (v: boolean) => void;
    setWireguard: (v: boolean) => void;
    setAnyconnect: (v: boolean) => void;
    setL2tp: (v: boolean) => void;
    setExpiryType: (v: "none" | "duration_days" | "first_connection") => void;
    setExpiryDays: (v: number) => void;
    setVolumeValue: (v: number | null) => void;
    setVolumeUnit: (v: VolumeUnit) => void;
    setSpeedValue: (v: number | null) => void;
    setSpeedUnit: (v: SpeedUnit) => void;
    setMaxConnections: (v: number | null) => void;
    setNote: (v: string) => void;
    setSelectedNodeIds: (v: number[]) => void;
  },
  applyProtocols = true,
) {
  if (applyProtocols) {
    setters.setOpenvpn((template.openvpn_enabled ?? true) && isResellerProtocolAllowed(allowedProtocols, "openvpn"));
    setters.setWireguard((template.wireguard_enabled ?? false) && isResellerProtocolAllowed(allowedProtocols, "wireguard"));
    setters.setAnyconnect((template.anyconnect_enabled ?? false) && isResellerProtocolAllowed(allowedProtocols, "anyconnect"));
    setters.setL2tp((template.l2tp_ipsec_enabled ?? false) && isResellerProtocolAllowed(allowedProtocols, "l2tp"));
  }
  const expiry = template.expiry_type ?? "duration_days";
  setters.setExpiryType(
    expiry === "none" || expiry === "first_connection" ? expiry : "duration_days",
  );
  setters.setExpiryDays(template.expiry_days ?? 30);
  const templateBytes =
    template.data_limit_bytes != null && template.data_limit_bytes > 0
      ? template.data_limit_bytes
      : template.data_limit_gb != null && template.data_limit_gb > 0
        ? volumeToBytes(template.data_limit_gb, "gb")
        : template.data_limit_mb != null && template.data_limit_mb > 0
          ? volumeToBytes(template.data_limit_mb, "mb")
          : null;
  if (templateBytes != null) {
    const shown = bytesToVolume(templateBytes);
    setters.setVolumeValue(shown.value);
    setters.setVolumeUnit(shown.unit);
  } else {
    setters.setVolumeValue(null);
    setters.setVolumeUnit("gb");
  }
  const speed = kbpsToSpeed(template.speed_limit_kbps ?? null);
  setters.setSpeedValue(speed.value);
  setters.setSpeedUnit(speed.unit);
  setters.setMaxConnections(template.max_connections ?? null);
  setters.setNote(template.note ?? "");
  setters.setSelectedNodeIds(template.node_ids ?? []);
}

function BulkFieldError({ fieldId, message }: { fieldId: string; message?: string }) {
  return message ? <p id={fieldId + "-error"} role="alert" className="text-sm text-destructive">{message}</p> : null;
}

function bulkErrorProps(id: string, message?: string) {
  return { "aria-invalid": Boolean(message), "aria-describedby": message ? id + "-error" : undefined };
}

function buildTemplate(values: {
  openvpn: boolean;
  wireguard: boolean;
  anyconnect: boolean;
  l2tp: boolean;
  expiryType: "none" | "duration_days" | "first_connection";
  expiryDays: number | "";
  volumeValue: number | null;
  volumeUnit: VolumeUnit;
  speedValue: number | null;
  speedUnit: SpeedUnit;
  maxConnections: number | null;
  note: string;
  nodeIds: number[];
}): BulkUserTemplate {
  const volume = volumeToApiPayload(values.volumeValue, values.volumeUnit);
  const speed = speedToApiPayload(values.speedValue, values.speedUnit);
  return {
    openvpn_enabled: values.openvpn,
    wireguard_enabled: values.wireguard,
    anyconnect_enabled: values.anyconnect,
    l2tp_ipsec_enabled: values.l2tp,
    expiry_type: values.expiryType,
    expiry_days: typeof values.expiryDays === "number" ? values.expiryDays : null,
    note: values.note.trim() || null,
    max_connections: values.maxConnections && values.maxConnections > 0 ? values.maxConnections : null,
    is_active: true,
    node_ids: values.nodeIds,
    ...volume,
    ...speed,
  };
}

function previewRangeUsernames(prefix: string, start: number, count: number): string[] {
  if (!prefix.trim() || count < 1) return [];
  const end = start + count - 1;
  const width = Math.max(String(start).length, String(end).length);
  const sample = [start, start + 1, end].filter((v, i, arr) => v <= end && arr.indexOf(v) === i);
  return sample.map((n) => `${prefix.trim()}${String(n).padStart(width, "0")}`);
}

function parseOptionalInt(raw: string, max?: number): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isFinite(parsed)) return null;
  if (max != null) return Math.min(max, parsed);
  return parsed;
}

export interface BulkOperationsDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  selectedUserIds: number[];
  onComplete: () => void;
  initialTab?: DialogTab;
  createOnly?: boolean;
  assignableNodes?: Node[];
  assignableNodesReady?: boolean;
  resellerId?: number;
  shopName?: string | null;
  shopCatalog?: OwnerShopCatalog;
  onRetryShopCatalog?: () => void;
  shopCatalogRetrying?: boolean;
}

export function BulkOperationsDialog({
  open,
  onOpenChange,
  selectedUserIds,
  onComplete,
  initialTab = "create",
  createOnly = false,
  assignableNodes = [],
  assignableNodesReady = true,
  resellerId,
  shopName,
  shopCatalog = unrestrictedShopCatalog(),
  onRetryShopCatalog,
  shopCatalogRetrying = false,
}: BulkOperationsDialogProps) {
  const { t } = useI18n();
  const { allowedProtocols, isReseller, scopeReady, me } = useResellerScope();
  const shopAllowedProtocols = shopCatalog.allowedProtocols;
  const shopCatalogBlocked = shopCatalogBlocksSubmit(shopCatalog);
  const catalogProtocols = useMemo(
    () => resolveActorProtocolCatalog(shopCatalog, allowedProtocols),
    [shopCatalog, allowedProtocols],
  );
  const requireVolume = isReseller && Boolean(me?.cap_allocation);
  const maxSpeedKbps =
    isReseller && me?.speed_limit_kbps && me.speed_limit_kbps > 0 ? me.speed_limit_kbps : null;
  const scopeOptions = useMemo(
    () =>
      SCOPE_OPTION_KEYS.map((s) => ({
        value: s.value,
        label: t(s.labelKey),
        description: t(shopName ? s.shopDescKey : s.descKey),
      })),
    [t, shopName],
  );
  const actionOptions = useMemo(
    () =>
      ACTION_OPTION_KEYS.map((a) => ({
        ...a,
        label: t(a.labelKey),
      })),
    [t],
  );
  const [tab, setTab] = useState<DialogTab>(initialTab);
  const [createMode, setCreateMode] = useState<CreateMode>("range");
  const [prefix, setPrefix] = useState("user");
  const [rangeStartInput, setRangeStartInput] = useState("1");
  const [rangeCountInput, setRangeCountInput] = useState("10");
  const [usernameList, setUsernameList] = useState("");
  const [openvpn, setOpenvpn] = useState(!isReseller);
  const [wireguard, setWireguard] = useState(false);
  const [anyconnect, setAnyconnect] = useState(false);
  const [l2tp, setL2tp] = useState(false);
  const [expiryType, setExpiryType] = useState<"none" | "duration_days" | "first_connection">(
    "duration_days",
  );
  const [expiryDays, setExpiryDays] = useState<number | "">(30);
  const [createAttempted, setCreateAttempted] = useState(false);
  const [modifyAttempted, setModifyAttempted] = useState(false);
  const [templateAttempted, setTemplateAttempted] = useState(false);
  const [volumeValue, setVolumeValue] = useState<number | null>(null);
  const [volumeUnit, setVolumeUnit] = useState<VolumeUnit>("gb");
  const [speedValue, setSpeedValue] = useState<number | null>(null);
  const [speedUnit, setSpeedUnit] = useState<SpeedUnit>("mbps");
  const [maxConnections, setMaxConnections] = useState<number | null>(1);
  const [note, setNote] = useState("");
  const [selectedNodeIds, setSelectedNodeIds] = useState<number[]>([]);
  const [scope, setScope] = useState<BulkUserScope>(() => defaultBulkScope(selectedUserIds));
  const [action, setAction] = useState<BulkUserAction>("extend_expiry_days");
  const [actionDays, setActionDays] = useState<number | "">(30);
  const [actionVolumeGb, setActionVolumeGb] = useState<number | "">(10);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<BulkProgressState | null>(null);
  const [confirmDestructive, setConfirmDestructive] = useState(false);
  const [selectedTemplateId, setSelectedTemplateId] = useState<string>("");
  const [saveTemplateName, setSaveTemplateName] = useState("");
  const [showSaveTemplate, setShowSaveTemplate] = useState(false);
  const queryClient = useQueryClient();
  const appliedDefaultTemplateRef = useRef(false);
  const protocolDefaultsRef = useRef(false);

  const templatesQuery = useQuery({
    queryKey: ["bulk-templates"],
    queryFn: () => usersApi.listBulkTemplates(),
    enabled: open && !createOnly,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
  });

  useEffect(() => {
    if (!open || !isReseller) return;
    void queryClient.invalidateQueries({ queryKey: ["reseller-me"] });
  }, [open, isReseller, queryClient]);
  const savedTemplates = templatesQuery.data ?? [];

  useEffect(() => {
    if (!assignableNodesReady) return;
    const allowed = new Set(assignableNodes.map((node) => node.id));
    const next = selectedNodeIds.filter((id) => allowed.has(id));
    if (next.length === selectedNodeIds.length) return;
    setSelectedNodeIds(next);
    toast.warning(t("users.bulkDialog.nodesUnavailable"));
  }, [assignableNodes, assignableNodesReady, selectedNodeIds, t]);

  useEffect(() => {
    if (!open) {
      protocolDefaultsRef.current = false;
      return;
    }
    if (shopAllowedProtocols !== undefined) {
      if (protocolDefaultsRef.current) return;
      protocolDefaultsRef.current = true;
      setOpenvpn(isResellerProtocolAllowed(shopAllowedProtocols, "openvpn"));
      setWireguard(isResellerProtocolAllowed(shopAllowedProtocols, "wireguard"));
      setAnyconnect(isResellerProtocolAllowed(shopAllowedProtocols, "anyconnect"));
      setL2tp(isResellerProtocolAllowed(shopAllowedProtocols, "l2tp"));
      return;
    }
    if (!isReseller || !scopeReady || protocolDefaultsRef.current) return;
    protocolDefaultsRef.current = true;
    setOpenvpn(false);
    setWireguard(false);
    setAnyconnect(false);
    setL2tp(false);
  }, [open, isReseller, scopeReady, allowedProtocols, shopAllowedProtocols]);

  useEffect(() => {
    if (!open) {
      appliedDefaultTemplateRef.current = false;
      return;
    }
    if (appliedDefaultTemplateRef.current) return;
    const list = templatesQuery.data;
    if (!list || list.length === 0) return;
    appliedDefaultTemplateRef.current = true;
    const defaultTemplate = list.find((row) => row.is_default) ?? list[0];
    if (!defaultTemplate) return;
    setSelectedTemplateId(String(defaultTemplate.id));
    applyTemplateToForm(
      defaultTemplate.template,
      catalogProtocols,
      {
        setOpenvpn,
        setWireguard,
        setAnyconnect,
        setL2tp,
        setExpiryType,
        setExpiryDays,
        setVolumeValue,
        setVolumeUnit,
        setSpeedValue,
        setSpeedUnit,
        setMaxConnections,
        setNote,
        setSelectedNodeIds,
      },
      !isReseller && shopAllowedProtocols === undefined,
    );
  }, [open, templatesQuery.data, catalogProtocols, isReseller, shopAllowedProtocols]);

  useEffect(() => {
    if (!open) {
      setConfirmDestructive(false);
      setShowSaveTemplate(false);
      setSaveTemplateName("");
      setCreateAttempted(false);
      setModifyAttempted(false);
      setTemplateAttempted(false);
      setSelectedTemplateId("");
      return;
    }
    setTab(initialTab);
    setConfirmDestructive(false);
    setScope(defaultBulkScope(selectedUserIds));
  }, [open, initialTab, selectedUserIds]);

  const modifyBlocked =
    (scope === "selected" && selectedUserIds.length === 0) ||
    (scope === "selected" && selectedUserIds.length > BULK_SELECTED_MAX);

  const rangeStart = parseOptionalInt(rangeStartInput) ?? 0;
  const rangeCount = parseOptionalInt(rangeCountInput, 500) ?? 0;

  const listUsernames = useMemo(() => parseUsernameList(usernameList), [usernameList]);
  const rangePreview = useMemo(
    () => previewRangeUsernames(prefix, rangeStart, rangeCount),
    [prefix, rangeStart, rangeCount],
  );
  const createTotal =
    createMode === "range" ? rangeCount : listUsernames.length;
  const expiryError = expiryType !== "none" && (expiryDays === "" || !Number.isInteger(expiryDays) || expiryDays < 1 || expiryDays > 3650)
    ? t("users.form.validation.expiryDays") : undefined;
  const createErrors = {
    prefix: createMode === "range" && !prefix.trim() ? t("users.bulkDialog.prefixRequired") : undefined,
    start: createMode === "range" && (!rangeStartInput.trim() || rangeStart < 0) ? t("users.bulkDialog.startNumberRequired") : undefined,
    count: createMode === "range" && rangeCount < 1 ? t("users.bulkDialog.countRequired") : undefined,
    names: createMode === "list" && listUsernames.length < 1 ? t("users.bulkDialog.noUsernames") : undefined,
    expiry: expiryError,
    nodes: selectedNodeIds.length < 1 ? t("users.bulkDialog.selectNode") : undefined,
    protocols: !([[openvpn, "openvpn"], [wireguard, "wireguard"], [anyconnect, "anyconnect"], [l2tp, "l2tp"]] as const)
      .some(([checked, protocol]) => checked && isResellerProtocolAllowed(catalogProtocols, protocol))
      ? t("users.bulkDialog.enableProtocol") : undefined,
    volume: requireVolume && (volumeValue == null || volumeValue <= 0) ? t("users.bulkDialog.volumeRequired") : undefined,
  };
  const createError = (key: keyof typeof createErrors) => createAttempted ? createErrors[key] : undefined;
  const selectedAction = actionOptions.find((a) => a.value === action);
  const modifyDaysError = selectedAction?.needsDays && (actionDays === "" || !Number.isInteger(actionDays) || actionDays < 1 || actionDays > 3650)
    ? t("users.form.validation.expiryDays") : undefined;
  const modifyVolumeError = selectedAction?.needsVolume && actionVolumeGb === ""
    ? t("users.bulkDialog.actionVolumeRequired")
    : selectedAction?.needsVolume && Number(actionVolumeGb) <= 0 && (requireVolume || action === "add_data_limit_gb")
      ? t(requireVolume ? "users.bulkDialog.volumeRequired" : "users.bulkDialog.actionVolumeRequired")
      : undefined;


  const scopeLabel = scopeOptions.find((s) => s.value === scope)?.label ?? scope;

  function loadSelectedTemplate() {
    const row = savedTemplates.find((item) => String(item.id) === selectedTemplateId);
    if (!row) {
      toast.error(t("users.bulkDialog.selectTemplate"));
      return;
    }
    applyTemplateToForm(row.template, catalogProtocols, {
      setOpenvpn,
      setWireguard,
      setAnyconnect,
      setL2tp,
      setExpiryType,
      setExpiryDays,
      setVolumeValue,
      setVolumeUnit,
      setSpeedValue,
      setSpeedUnit,
      setMaxConnections,
      setNote,
      setSelectedNodeIds,
    });
    toast.success(t("users.bulkDialog.templateLoaded", { name: row.name }));
  }

  async function saveCurrentTemplate() {
    setTemplateAttempted(true);
    const name = saveTemplateName.trim();
    if (!name || expiryError) return;
    const template = buildTemplate({
      openvpn: openvpn && isResellerProtocolAllowed(catalogProtocols, "openvpn"),
      wireguard: wireguard && isResellerProtocolAllowed(catalogProtocols, "wireguard"),
      anyconnect: anyconnect && isResellerProtocolAllowed(catalogProtocols, "anyconnect"),
      l2tp: l2tp && isResellerProtocolAllowed(catalogProtocols, "l2tp"),
      expiryType,
      expiryDays,
      volumeValue,
      volumeUnit,
      speedValue,
      speedUnit,
      maxConnections,
      note,
      nodeIds: selectedNodeIds,
    });
    setBusy(true);
    try {
      await usersApi.createBulkTemplate({ name, template, is_default: savedTemplates.length === 0 });
      await queryClient.invalidateQueries({ queryKey: ["bulk-templates"] });
      toast.success(t("users.bulkDialog.templateSaved", { name }));
      setShowSaveTemplate(false);
      setSaveTemplateName("");
    } catch (e) {
      toast.error(formatBulkError(e, t("users.bulkDialog.requestTimeout"), t("users.bulkDialog.requestFailed")));
    } finally {
      setBusy(false);
    }
  }

  async function deleteSelectedTemplate() {
    const row = savedTemplates.find((item) => String(item.id) === selectedTemplateId);
    if (!row) {
      toast.error(t("users.bulkDialog.selectTemplateDelete"));
      return;
    }
    setBusy(true);
    try {
      await usersApi.deleteBulkTemplate(row.id);
      await queryClient.invalidateQueries({ queryKey: ["bulk-templates"] });
      setSelectedTemplateId("");
      toast.success(t("users.bulkDialog.templateDeleted", { name: row.name }));
    } catch (e) {
      toast.error(formatBulkError(e, t("users.bulkDialog.requestTimeout"), t("users.bulkDialog.requestFailed")));
    } finally {
      setBusy(false);
    }
  }

  async function runBulkCreate() {
    if (!assignableNodesReady) return;
    setCreateAttempted(true);
    if (Object.values(createErrors).some(Boolean)) return;
    if (shopCatalogBlocked) {
      toast.error(
        shopCatalog.failed
          ? t("users.bulkDialog.shopCatalogError")
          : t("users.bulkDialog.shopCatalogLoading"),
      );
      return;
    }
    const template = buildTemplate({
      openvpn: openvpn && isResellerProtocolAllowed(catalogProtocols, "openvpn"),
      wireguard: wireguard && isResellerProtocolAllowed(catalogProtocols, "wireguard"),
      anyconnect: anyconnect && isResellerProtocolAllowed(catalogProtocols, "anyconnect"),
      l2tp: l2tp && isResellerProtocolAllowed(catalogProtocols, "l2tp"),
      expiryType,
      expiryDays,
      volumeValue,
      volumeUnit,
      speedValue,
      speedUnit,
      maxConnections,
      note,
      nodeIds: selectedNodeIds,
    });

    if (requireVolume && (me?.stats.unlimited_user_count ?? 0) > 0) {
      toast.error(t("users.bulkDialog.leftoverUnlimited"));
      return;
    }
    if (requireVolume && me?.traffic_pool_bytes) {
      const perUser = volumeToBytes(volumeValue, volumeUnit);
      if (perUser != null) {
        const remaining = Math.max(0, me.traffic_pool_bytes - me.stats.allocated_bytes);
        if (perUser * createTotal > remaining) {
          toast.error(
            t("users.bulkDialog.volumeExceedsRemaining", { remaining: formatBytes(remaining) }),
          );
          return;
        }
      }
    }
    const requested = speedToApiPayload(speedValue, speedUnit).speed_limit_kbps;
    if (requested != null && requested > MAX_SPEED_LIMIT_KBPS) {
      toast.error(
        t("users.form.validation.speedExceedsMax", {
          limit: formatSpeedLimit(MAX_SPEED_LIMIT_KBPS),
        }),
      );
      return;
    }
    if (maxSpeedKbps != null && requested != null && requested > maxSpeedKbps) {
      toast.error(
        t("users.form.validation.speedExceedsCap", { limit: formatSpeedLimit(maxSpeedKbps) }),
      );
      return;
    }
    if (createTotal > BULK_CREATE_MAX) {
      toast.error(t("users.bulkDialog.maxBatch", { max: BULK_CREATE_MAX }));
      return;
    }

    setBusy(true);
    setProgress({
      done: 0,
      total: createTotal,
      label: t("users.bulkDialog.confirmingBatch"),
      indeterminate: true,
    });
    try {
      const payload =
        createMode === "range"
          ? { prefix: prefix.trim(), start: rangeStart, count: rangeCount, template }
          : { usernames: listUsernames, template };

      const result = await usersApi.bulkCreate(payload, resellerId);
      const errors = result.errors ?? [];
      const pending = errors.filter((item) => item.user_id != null && item.username);
      const other = errors.filter((item) => item.user_id == null || !item.username);
      const made = result.created + pending.length;
      const skipped = result.skipped;
      if (bulkCreatePoolExhausted(other)) {
        toast.error(t("users.bulkDialog.poolExhausted", { created: made }));
      } else if (made > 0 || skipped > 0) {
        const msg =
          skipped > 0
            ? t("users.bulkDialog.createdSkipped", { created: made, skipped })
            : t("users.bulkDialog.createdCount", { count: made });
        toast.success(msg);
      }
      if (pending.length > 0) {
        const names = pending.map((item) => item.username).filter((name): name is string => Boolean(name));
        const shown = names.slice(0, 8).join(", ");
        toast.message(t("users.bulkDialog.stillWaiting", { count: pending.length }), {
          description: names.length > 8 ? `${shown} …` : shown,
        });
      }
      if (other.length > 0 && !bulkCreatePoolExhausted(other)) {
        toast.message(t("users.bulkDialog.issuesCount", { count: other.length }), {
          description: other
            .slice(0, 3)
            .map((item) => item.message)
            .join("\n"),
        });
      }
      onComplete();
      onOpenChange(false);
    } catch (e) {
      toast.error(formatBulkError(e, t("users.bulkDialog.requestTimeout"), t("users.bulkDialog.requestFailed")));
      onComplete();
    } finally {
      setBusy(false);
      setProgress(null);
    }
  }

  async function runBulkAction() {
    if (modifyBlocked) {
      toast.error(t("users.bulkDialog.selectOrScope"));
      return;
    }
    setModifyAttempted(true);
    if (modifyDaysError || modifyVolumeError) return;
    if ((selectedAction?.destructive || selectedAction?.needsConfirm) && !confirmDestructive) {
      setConfirmDestructive(true);
      return;
    }
    if (
      requireVolume &&
      (action === "add_data_limit_gb" || action === "set_data_limit_gb") &&
      me?.traffic_pool_bytes &&
      scope === "selected" &&
      selectedUserIds.length > 0
    ) {
      const perUser = volumeToBytes(Number(actionVolumeGb), "gb");
      if (perUser != null) {
        const remaining = Math.max(0, me.traffic_pool_bytes - me.stats.allocated_bytes);
        if (action === "add_data_limit_gb" && perUser * selectedUserIds.length > remaining) {
          toast.error(
            t("users.bulkDialog.volumeExceedsRemaining", { remaining: formatBytes(remaining) }),
          );
          return;
        }
      }
    }

    setBusy(true);
    setProgress(null);
    try {
      const basePayload = {
        action,
        scope,
        ...(selectedAction?.needsDays ? { days: Number(actionDays) } : {}),
        ...(selectedAction?.needsVolume ? { data_limit_gb: Number(actionVolumeGb) } : {}),
      };

      const actionLabel =
        action === "delete"
          ? t("users.bulkDialog.progressDeleting")
          : action === "resync"
            ? t("users.bulkDialog.progressResync")
            : t("users.bulkDialog.progressApplying");

      let processed = 0;
      let failed = 0;
      const errorMessages: string[] = [];
      const warnings: string[] = [];

      if (action === "delete") {
        const targetIds =
          scope === "selected"
            ? selectedUserIds
            : (await usersApi.bulkScopeIds(scope, resellerId)).user_ids;
        if (targetIds.length === 0) {
          toast.message(t("users.bulkDialog.noUsersMatched"));
          return;
        }
        const aggregate = await runBulkActionChunks(
          targetIds,
          BULK_PROGRESS_CHUNK,
          actionLabel,
          (ids) =>
            usersApi.bulkAction(
              {
                ...basePayload,
                scope: "selected",
                user_ids: ids,
              },
              resellerId,
            ),
          (jobId) => usersApi.bulkActionJobStatus(jobId),
          setProgress,
        );
        processed = aggregate.processed;
        failed = aggregate.failed;
        errorMessages.push(...aggregate.errorMessages);
        warnings.push(...aggregate.warnings);
      } else if (scope === "selected" && selectedUserIds.length > 0) {
        const total = selectedUserIds.length;
        setProgress({ done: 0, total, label: actionLabel });
        const started = await usersApi.bulkAction(
          {
            ...basePayload,
            scope: "selected",
            user_ids: selectedUserIds,
          },
          resellerId,
        );
        const result = await waitForBulkActionJob(
          started.job_id,
          started.target_count,
          actionLabel,
          (jobId) => usersApi.bulkActionJobStatus(jobId),
          setProgress,
        );
        processed = result.processed_count;
        failed = bulkJobAccountedFailed(result);
        for (const err of result.errors ?? []) {
          if (errorMessages.length < 8) errorMessages.push(bulkText(err.message));
        }
        warnings.push(...(result.warnings ?? []).map(bulkText));
      } else {
        const scopeIds = await usersApi.bulkScopeIds(scope, resellerId);
        const total = scopeIds.count;
        setProgress({ done: 0, total: Math.max(total, 1), label: actionLabel });
        const started = await usersApi.bulkAction(
          {
            ...basePayload,
            ...(scope === "selected" ? { user_ids: selectedUserIds } : {}),
          },
          resellerId,
        );
        const result = await waitForBulkActionJob(
          started.job_id,
          started.target_count,
          actionLabel,
          (jobId) => usersApi.bulkActionJobStatus(jobId),
          setProgress,
        );
        processed = result.processed_count;
        failed = bulkJobAccountedFailed(result);
        for (const err of result.errors ?? []) {
          if (errorMessages.length < 8) errorMessages.push(bulkText(err.message));
        }
        warnings.push(...(result.warnings ?? []).map(bulkText));
      }

      toast.success(bulkActionSuccessMessage(action, processed, failed, warnings, t));
      if (warnings.length > 0 && failed === 0) {
        toast.message(t("users.toasts.note"), { description: warnings.slice(0, 2).join("\n") });
      }
      if (errorMessages.length > 0) {
        toast.message(t("users.bulkDialog.errorsCount", { count: errorMessages.length }), {
          description: errorMessages.slice(0, 3).join("\n"),
        });
      }
      onComplete();
      onOpenChange(false);
    } catch (e) {
      toast.error(formatBulkError(e, t("users.bulkDialog.requestTimeout"), t("users.bulkDialog.requestFailed")));
    } finally {
      setBusy(false);
      setProgress(null);
      setConfirmDestructive(false);
    }
  }

  const primaryLabel =
    tab === "create"
      ? busy && progress?.indeterminate
        ? t("users.bulkDialog.confirming")
        : busy && progress
          ? `${progress.done}/${progress.total}`
          : busy
            ? t("users.bulkDialog.creating")
            : t("users.bulkDialog.createCount", { count: createTotal })
      : busy && progress
        ? `${progress.done}/${progress.total}`
        : busy
          ? t("users.bulkDialog.applying")
          : selectedAction?.destructive
            ? confirmDestructive
              ? t("users.bulkDialog.deletePermanent")
              : t("users.bulkDialog.confirmDeleteBtn")
            : selectedAction?.needsConfirm
              ? confirmDestructive
                ? t("users.resetTraffic")
                : t("users.bulkDialog.confirmResetBtn")
              : t("users.bulkDialog.apply");

  function handlePrimary() {
    if (tab === "create") void runBulkCreate();
    else void runBulkAction();
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (busy) return;
        onOpenChange(next);
      }}
    >
      <DialogContent initialFocus="content" data-users-modal="bulk" className={`apd-neo-tokens ${shellStyles.dialog} ${styles.dialog}`}>
        <DialogHeader className={styles.dialogHeader}>
          <DialogTitle className="flex items-center gap-2">
            <Layers className="h-5 w-5 shrink-0" />
            {t("users.bulkDialog.title")}
          </DialogTitle>
          <DialogDescription>
            {shopName
              ? t("users.bulkDialog.descriptionShop", { name: shopName })
              : t("users.bulkDialog.description")}
          </DialogDescription>
        </DialogHeader>

        <DialogSelectGroup>
        <div className={styles.dialogBody}>
        <Tabs
          value={tab}
          onValueChange={(v) => {
            setTab(v as DialogTab);
            setConfirmDestructive(false);
          }}
          className={styles.modalTabs}
        >
          <TabsList className={createOnly ? "grid w-full grid-cols-1" : "grid w-full grid-cols-2"}>
            <TabsTrigger value="create" className="gap-2" type="button">
              <ListPlus className="h-4 w-4 shrink-0" />
              {t("users.bulkDialog.tabCreate")}
            </TabsTrigger>
            {createOnly ? null : (
              <TabsTrigger value="modify" className="gap-2" type="button">
                <Users className="h-4 w-4 shrink-0" />
                {t("users.bulkDialog.tabModify")}
              </TabsTrigger>
            )}
          </TabsList>

          <TabsContent value="create" className={styles.bulkCreate}>
            {createOnly ? null : <div className={styles.templatePanel}>
              <div className="flex items-center gap-2 text-sm font-medium">
                <Bookmark className="h-4 w-4 shrink-0 text-muted-foreground" />
                {t("users.bulkDialog.savedTemplate")}
              </div>
              <div className="flex flex-col gap-2 sm:flex-row sm:items-end">
                <div className="min-w-0 flex-1 space-y-2">
                  <Label htmlFor="bulk-template-select">{t("users.bulkDialog.preset")}</Label>
                  <BulkFieldSelect
                    id="bulk-template-select"
                    value={selectedTemplateId}
                    onValueChange={setSelectedTemplateId}
                    options={[
                      { value: "", label: savedTemplates.length ? t("users.bulkDialog.chooseTemplate") : t("users.bulkDialog.noTemplates") },
                      ...savedTemplates.map((row) => ({
                        value: String(row.id),
                        label: row.is_default ? `${row.name} ${t("users.bulkDialog.defaultSuffix")}` : row.name,
                      })),
                    ]}
                  />
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button type="button" variant="secondary" size="sm" onClick={loadSelectedTemplate} disabled={!selectedTemplateId || busy}>
                    {t("users.bulkDialog.load")}
                  </Button>
                  <Button type="button" variant="outline" size="sm" onClick={() => setShowSaveTemplate((v) => !v)} disabled={busy}>
                    {t("users.bulkDialog.saveCurrent")}
                  </Button>
                  <Button type="button" variant="destructive" size="sm" onClick={() => void deleteSelectedTemplate()} disabled={!selectedTemplateId || busy}>
                    {t("common.delete")}
                  </Button>
                </div>
              </div>
              {showSaveTemplate ? (
                <div className="flex flex-col gap-2 sm:flex-row sm:items-end">
                  <div className="min-w-0 flex-1 space-y-2">
                    <Label htmlFor="bulk-template-name">{t("users.bulkDialog.templateName")}</Label>
                    <Input {...bulkErrorProps("bulk-template-name", templateAttempted && !saveTemplateName.trim() ? t("users.bulkDialog.templateNameRequired") : undefined)}
                      id="bulk-template-name"
                      value={saveTemplateName}
                      onChange={(e) => setSaveTemplateName(e.target.value)}
                      placeholder={t("users.bulkDialog.templateNamePlaceholder")}
                    />
                    <BulkFieldError fieldId="bulk-template-name" message={templateAttempted && !saveTemplateName.trim() ? t("users.bulkDialog.templateNameRequired") : undefined} />
                  </div>
                  <Button type="button" size="sm" onClick={() => void saveCurrentTemplate()} disabled={busy}>
                    {t("users.bulkDialog.savePreset")}
                  </Button>
                </div>
              ) : null}
            </div>}

            <div className="space-y-2">
              <Label htmlFor="bulk-create-mode">{t("users.bulkDialog.inputMode")}</Label>
              <BulkFieldSelect
                id="bulk-create-mode"
                value={createMode}
                onValueChange={(v) => setCreateMode(v)}
                options={[
                  { value: "range", label: t("users.bulkDialog.modeRange") },
                  { value: "list", label: t("users.bulkDialog.modeList") },
                ]}
              />
            </div>

            {createMode === "range" ? (
              <div className="grid gap-3 sm:grid-cols-3">
                <div className="space-y-2 sm:col-span-1">
                  <Label htmlFor="bulk-prefix">{t("users.bulkDialog.prefix")}</Label>
                  <Input
                    id="bulk-prefix"
                    {...bulkErrorProps("bulk-prefix", createError("prefix"))}
                    value={prefix}
                    onChange={(e) => setPrefix(e.target.value)}
                    placeholder="user"
                  />
                  <BulkFieldError fieldId="bulk-prefix" message={createError("prefix")} />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="bulk-start">{t("users.bulkDialog.startNumber")}</Label>
                  <Input
                    id="bulk-start"
                    {...bulkErrorProps("bulk-start", createError("start"))}
                    type="number"
                    min={0}
                    inputMode="numeric"
                    value={rangeStartInput}
                    onChange={(e) => setRangeStartInput(e.target.value)}
                    onBlur={() => {
                      if (rangeStartInput.trim() === "") return;
                      const parsed = parseOptionalInt(rangeStartInput);
                      if (parsed == null || parsed < 0) setRangeStartInput("0");
                    }}
                  />
                  <BulkFieldError fieldId="bulk-start" message={createError("start")} />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="bulk-count">{t("users.bulkDialog.countMax500")}</Label>
                  <Input
                    id="bulk-count"
                    {...bulkErrorProps("bulk-count", createError("count"))}
                    type="number"
                    min={1}
                    max={500}
                    inputMode="numeric"
                    value={rangeCountInput}
                    onChange={(e) => setRangeCountInput(e.target.value)}
                    onBlur={() => {
                      if (rangeCountInput.trim() === "") return;
                      const parsed = parseOptionalInt(rangeCountInput, 500);
                      if (parsed == null || parsed < 1) setRangeCountInput("1");
                      else if (parsed > 500) setRangeCountInput("500");
                    }}
                  />
                  <BulkFieldError fieldId="bulk-count" message={createError("count")} />
                </div>
                {rangePreview.length > 0 && (
                  <p className="text-xs text-muted-foreground sm:col-span-3">
                    {t("users.bulkDialog.preview", {
                      sample: rangePreview.join(", "),
                      more: rangeCount > rangePreview.length
                        ? t("users.bulkDialog.previewMore", { count: rangeCount - rangePreview.length })
                        : "",
                    })}
                  </p>
                )}
              </div>
            ) : (
              <div className="space-y-2">
                <Label htmlFor="bulk-usernames">{t("users.bulkDialog.usernamesLabel")}</Label>
                <Textarea
                  id="bulk-usernames"
                    {...bulkErrorProps("bulk-usernames", createError("names"))}
                  rows={6}
                  value={usernameList}
                  onChange={(e) => setUsernameList(e.target.value)}
                  placeholder={"alice\nbob\ncustomer-001"}
                />
                  <BulkFieldError fieldId="bulk-usernames" message={createError("names")} />
                <p className="text-xs text-muted-foreground">
                  {t("users.bulkDialog.usernameCount", { count: listUsernames.length })}
                </p>
              </div>
            )}

            <div className={styles.formPanel}>
              <p className="text-sm font-medium">{t("users.bulkDialog.nodesRequired")}</p>
              <p className="text-xs text-muted-foreground">
                {t("users.bulkDialog.nodesHint")}
              </p>
              {assignableNodes.length === 0 ? (
                <p className="text-sm text-muted-foreground">{t("users.bulkDialog.noNodes")}</p>
              ) : (
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {assignableNodes.map((node) => (
                    <label
                      key={node.id}
                      className={styles.choiceCard}
                    >
                      <Checkbox
                        checked={selectedNodeIds.includes(node.id)}
                        onCheckedChange={(v) => {
                          const checked = v === true;
                          setSelectedNodeIds((prev) =>
                            checked
                              ? [...prev, node.id]
                              : prev.filter((id) => id !== node.id),
                          );
                        }}
                      />
                      <span className="truncate">
                        {node.display_name || node.name}
                        {node.is_panel_host ? ` ${t("users.form.panelHost")}` : ""}
                      </span>
                    </label>
                  ))}
                </div>
              )}
              <BulkFieldError fieldId="bulk-node-selection" message={createError("nodes")} />
            </div>

            <ShopCatalogStatus
              pending={shopCatalog.pending}
              failed={shopCatalog.failed}
              loadingText={t("users.bulkDialog.shopCatalogLoading")}
              errorText={t("users.bulkDialog.shopCatalogError")}
              onRetry={onRetryShopCatalog}
              retrying={shopCatalogRetrying}
            />

            <ProtocolTemplateSection
              allowedProtocols={catalogProtocols}
              openvpn={openvpn}
              wireguard={wireguard}
              anyconnect={anyconnect}
              l2tp={l2tp}
              onOpenvpn={setOpenvpn}
              onWireguard={setWireguard}
              onAnyconnect={setAnyconnect}
              onL2tp={setL2tp}
              fieldErrors={{ expiry: createError("expiry") ?? (templateAttempted ? expiryError : undefined), protocols: createError("protocols"), volume: createError("volume") }}
              expiryType={expiryType}
              expiryDays={expiryDays}
              onExpiryType={setExpiryType}
              onExpiryDays={setExpiryDays}
              volumeValue={volumeValue}
              volumeUnit={volumeUnit}
              onVolumeValue={setVolumeValue}
              onVolumeUnit={setVolumeUnit}
              requireVolume={requireVolume}
              maxSpeedKbps={maxSpeedKbps}
              speedValue={speedValue}
              speedUnit={speedUnit}
              onSpeedValue={setSpeedValue}
              onSpeedUnit={setSpeedUnit}
              maxConnections={maxConnections}
              onMaxConnections={setMaxConnections}
              note={note}
              onNote={setNote}
            />
          </TabsContent>

          <TabsContent value="modify" className={styles.bulkModify}>
            <div className="space-y-2">
              <Label htmlFor="bulk-scope">{t("users.bulkDialog.targetGroup")}</Label>
              <BulkFieldSelect
                id="bulk-scope"
                value={scope}
                onValueChange={(v) => {
                  setScope(v);
                  setConfirmDestructive(false);
                }}
                options={scopeOptions.map((s) => ({
                  value: s.value,
                  label:
                    s.value === "selected" ? `${s.label} (${selectedUserIds.length})` : s.label,
                }))}
              />
              <p className="text-xs text-muted-foreground">
                {scopeOptions.find((s) => s.value === scope)?.description}
              </p>
            </div>

            <div className="space-y-2">
              <Label htmlFor="bulk-action">{t("users.bulkDialog.action")}</Label>
              <BulkFieldSelect
                id="bulk-action"
                value={action}
                onValueChange={(v) => {
                  setAction(v);
                  setConfirmDestructive(false);
                }}
                options={actionOptions.map((a) => ({ value: a.value, label: a.label }))}
              />
            </div>

            {selectedAction?.needsDays && (
              <div className="space-y-2 max-w-xs">
                <Label htmlFor="bulk-days">{t("users.bulkDialog.days")}</Label>
                <Input
                  id="bulk-days"
                  {...bulkErrorProps("bulk-days", modifyAttempted ? modifyDaysError : undefined)}
                  type="number"
                  min={1}
                  max={3650}
                  value={actionDays}
                  onChange={(e) => setActionDays(e.target.value === "" ? "" : Number(e.target.value))}
                />
                <BulkFieldError fieldId="bulk-days" message={modifyAttempted ? modifyDaysError : undefined} />
              </div>
            )}

            {selectedAction?.needsVolume && (
              <div className="space-y-2 max-w-xs">
                <Label htmlFor="bulk-volume-gb">{t("users.bulkDialog.volumeGb")}</Label>
                <Input
                  id="bulk-volume-gb"
                  {...bulkErrorProps("bulk-volume-gb", modifyAttempted ? modifyVolumeError : undefined)}
                  type="number"
                  min={requireVolume ? 0.001 : 0}
                  step="any"
                  value={actionVolumeGb}
                  onChange={(e) => setActionVolumeGb(e.target.value === "" ? "" : Number(e.target.value))}
                />
                <BulkFieldError fieldId="bulk-volume-gb" message={modifyAttempted ? modifyVolumeError : undefined} />
                {requireVolume && (me?.stats.unlimited_user_count ?? 0) > 0 ? (
                  <p className="text-xs text-destructive">{t("users.bulkDialog.leftoverUnlimitedModify")}</p>
                ) : requireVolume ? (
                  <p className="text-xs text-muted-foreground">{t("users.bulkDialog.volumeRequiredHint")}</p>
                ) : null}
              </div>
            )}

            <p className="rounded-md border border-border/60 bg-muted/30 px-3 py-2 text-sm text-muted-foreground">
              <span className="font-medium text-foreground">{selectedAction?.label}</span>
              {" → "}
              <span className="font-medium text-foreground">{scopeLabel}</span>
              {scope === "selected" && ` (${selectedUserIds.length})`}
            </p>

            {scope === "selected" && selectedUserIds.length === 0 && (
              <p className="text-sm text-muted-foreground">{t("users.bulkDialog.noRowsSelected")}</p>
            )}

            {scope === "selected" && selectedUserIds.length > BULK_SELECTED_MAX && (
              <p className="text-sm text-muted-foreground">
                {t("users.bulkSelectedLimit", { max: BULK_SELECTED_MAX })}
              </p>
            )}

            {selectedAction?.destructive && confirmDestructive && (
              <p className="text-sm text-destructive">{t("users.bulkDialog.confirmDelete")}</p>
            )}
            {selectedAction?.needsConfirm && !selectedAction.destructive && confirmDestructive && (
              <p className="text-sm text-warning">
                {t("users.bulkDialog.confirmReset")}
              </p>
            )}
          </TabsContent>
        </Tabs>

        {progress ? <BulkProgressBanner progress={progress} /> : null}
        </div>
        </DialogSelectGroup>

        <div className={styles.dialogActions}>
          <Button
            type="button"
            variant="outline"
            className="min-h-11 w-full sm:min-h-0 sm:w-auto"
            onClick={() => onOpenChange(false)}
            disabled={busy}
          >
            {t("common.cancel")}
          </Button>
          <Button
            type="button"
            className="min-h-11 w-full sm:min-h-0 sm:w-auto"
            variant={tab === "modify" && selectedAction?.destructive ? "destructive" : "default"}
            onClick={handlePrimary}
            disabled={
              busy ||
              (tab === "create" &&
                (!assignableNodesReady ||
                  shopCatalogBlocked ||
                  (isReseller && !scopeReady))) ||
              (tab === "modify" && modifyBlocked)
            }
          >
            {primaryLabel}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}

function ProtocolTemplateSection({
  fieldErrors,
  allowedProtocols,
  openvpn,
  wireguard,
  anyconnect,
  l2tp,
  onOpenvpn,
  onWireguard,
  onAnyconnect,
  onL2tp,
  expiryType,
  expiryDays,
  onExpiryType,
  onExpiryDays,
  volumeValue,
  volumeUnit,
  onVolumeValue,
  onVolumeUnit,
  requireVolume = false,
  maxSpeedKbps = null,
  speedValue,
  speedUnit,
  onSpeedValue,
  onSpeedUnit,
  maxConnections,
  onMaxConnections,
  note,
  onNote,
}: {
  fieldErrors: { expiry?: string; protocols?: string; volume?: string };
  allowedProtocols: string[] | null;
  openvpn: boolean;
  wireguard: boolean;
  anyconnect: boolean;
  l2tp: boolean;
  onOpenvpn: (v: boolean) => void;
  onWireguard: (v: boolean) => void;
  onAnyconnect: (v: boolean) => void;
  onL2tp: (v: boolean) => void;
  expiryType: "none" | "duration_days" | "first_connection";
  expiryDays: number | "";
  onExpiryType: (v: "none" | "duration_days" | "first_connection") => void;
  onExpiryDays: (v: number | "") => void;
  volumeValue: number | null;
  volumeUnit: VolumeUnit;
  onVolumeValue: (v: number | null) => void;
  onVolumeUnit: (v: VolumeUnit) => void;
  requireVolume?: boolean;
  maxSpeedKbps?: number | null;
  speedValue: number | null;
  speedUnit: SpeedUnit;
  onSpeedValue: (v: number | null) => void;
  onSpeedUnit: (v: SpeedUnit) => void;
  maxConnections: number | null;
  onMaxConnections: (v: number | null) => void;
  note: string;
  onNote: (v: string) => void;
}) {
  const { t } = useI18n();
  return (
    <div className={styles.formPanel}>
      <p className="text-sm font-medium">{t("users.bulkDialog.defaultsTitle")}</p>
      <div className="grid gap-3 sm:grid-cols-2">
        {(
          [
            ["openvpn", openvpn, onOpenvpn],
            ["wireguard", wireguard, onWireguard],
            ["anyconnect", anyconnect, onAnyconnect],
            ["l2tp_ipsec", l2tp, onL2tp],
          ] as const
        )
          .filter(([key]) => isResellerProtocolAllowed(allowedProtocols, key))
          .map(([key, checked, onChange]) => (
          <label key={key} className={styles.choiceCard}>
            <Checkbox checked={checked} onCheckedChange={(v) => onChange(v === true)} />
            {protocolLabel(key)}
          </label>
        ))}
      </div>
      <BulkFieldError fieldId="bulk-protocol-selection" message={fieldErrors.protocols} />
      {((anyconnect && isResellerProtocolAllowed(allowedProtocols, "anyconnect")) ||
        (l2tp && isResellerProtocolAllowed(allowedProtocols, "l2tp"))) && (
        <p className="text-xs text-muted-foreground">{t("users.bulkDialog.credentialGenHint")}</p>
      )}
      <div className="grid gap-3 sm:grid-cols-2">
          <div className="space-y-2">
            <Label htmlFor="bulk-expiry-type">{t("users.form.expiry")}</Label>
            <BulkFieldSelect
              id="bulk-expiry-type"
              value={expiryType}
              onValueChange={onExpiryType}
              options={[
                { value: "duration_days", label: t("users.bulkDialog.expiryDuration") },
                { value: "first_connection", label: t("users.bulkDialog.expiryFirstConnect") },
                { value: "none", label: t("users.bulkDialog.expiryNone") },
              ]}
            />
          </div>
          {expiryType !== "none" && (
            <div className="space-y-2">
              <Label htmlFor="bulk-expiry-days">{t("users.bulkDialog.days")}</Label>
              <Input
                id="bulk-expiry-days"
                {...bulkErrorProps("bulk-expiry-days", fieldErrors.expiry)}
                type="number"
                min={1}
                value={expiryDays}
                onChange={(e) => onExpiryDays(e.target.value === "" ? "" : Number(e.target.value))}
              />
              <BulkFieldError fieldId="bulk-expiry-days" message={fieldErrors.expiry} />
            </div>
          )}
          <div className="space-y-2">
            <Label htmlFor="bulk-create-volume">{t("users.bulkDialog.volumeLimit")}</Label>
            <QuantityWithUnit
              unit={
                <UnitSegment
                  ariaLabel={t("units.volumeUnit")}
                  value={volumeUnit}
                  onChange={onVolumeUnit}
                  options={[
                    { value: "gb", label: "GB" },
                    { value: "mb", label: "MB" },
                  ]}
                />
              }
            >
              <Input
                id="bulk-create-volume"
                {...bulkErrorProps("bulk-create-volume", fieldErrors.volume)}
                inputMode="decimal"
                autoComplete="off"
                min={requireVolume ? 0.001 : 0}
                step="any"
                placeholder={requireVolume ? t("users.form.volumeRequiredPlaceholder") : "∞"}
                value={volumeValue ?? ""}
                onChange={(e) =>
                  onVolumeValue(e.target.value === "" ? null : Number(e.target.value))
                }
              />
            </QuantityWithUnit>
            <BulkFieldError fieldId="bulk-create-volume" message={fieldErrors.volume} />
            {requireVolume ? (
              <p className="text-xs text-muted-foreground">{t("users.bulkDialog.volumeRequiredHint")}</p>
            ) : null}
          </div>
          <div className="space-y-2">
            <Label>{t("users.bulkDialog.speedLimit")}</Label>
            <QuantityWithUnit
              unit={
                <UnitSegment
                  ariaLabel={t("units.speedUnit")}
                  value={speedUnit}
                  onChange={onSpeedUnit}
                  options={[
                    { value: "mbps", label: t("units.mbpsShort") },
                    { value: "kbps", label: t("units.kbpsShort") },
                  ]}
                />
              }
            >
              <Input
                inputMode="decimal"
                autoComplete="off"
                min={0}
                step="any"
                placeholder={maxSpeedKbps ? formatSpeedLimit(maxSpeedKbps) : "∞"}
                value={speedValue ?? ""}
                onChange={(e) =>
                  onSpeedValue(e.target.value === "" ? null : Number(e.target.value))
                }
              />
            </QuantityWithUnit>
            {maxSpeedKbps ? (
              <p className="text-xs text-muted-foreground">
                {t("users.form.speedCapHint", { limit: formatSpeedLimit(maxSpeedKbps) })}
              </p>
            ) : null}
          </div>
          <div className="space-y-2">
            <Label htmlFor="bulk-max-conn">{t("users.form.maxConnections")}</Label>
            <Input
              id="bulk-max-conn"
              type="number"
              min={0}
              placeholder={t("users.form.unlimitedPlaceholder")}
              value={maxConnections ?? ""}
              onChange={(e) =>
                onMaxConnections(e.target.value === "" ? null : Number(e.target.value))
              }
            />
          </div>
          <div className="space-y-2 sm:col-span-2">
            <Label htmlFor="bulk-note">{t("users.bulkDialog.noteOptional")}</Label>
            <Input id="bulk-note" value={note} onChange={(e) => onNote(e.target.value)} />
          </div>
        </div>
    </div>
  );
}
