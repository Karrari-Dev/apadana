"use client";

import shellStyles from "@/components/layout/panel-shell.module.css";
import styles from "./users.module.css";
import { useEffect, useMemo, useRef, useState, type ChangeEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { zodResolver } from "@hookform/resolvers/zod";
import { useForm } from "react-hook-form";
import { z } from "zod";
import type { Node, TieredSpeedConfig, User } from "@/types/api";
import { UserTieredSpeedSection, defaultTieredSpeedConfig, validateTieredSpeedConfig } from "@/components/speed-tiers/user-tiered-speed-section";
import { nodesApi, usersApi } from "@/lib/api/endpoints";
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
import { PasswordInput } from "@/components/ui/password-input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { DialogSelect, DialogSelectGroup } from "@/components/ui/dropdown-select";
import { DisplayTimePreview } from "@/components/ui/display-time-preview";
import { QuantityWithUnit, UnitSegment } from "@/components/ui/unit-segment";
import { inferExpiryType, toDatetimeLocalValue, type ExpiryType } from "@/lib/user-expiry";
import { protocolLabel } from "@/lib/protocol-labels";
import {
  formatSpeedLimit,
  kbpsToSpeed,
  speedToApiPayload,
  MAX_SPEED_LIMIT_KBPS,
  type SpeedUnit,
} from "@/lib/speed-units";
import { bytesToVolume, resolveVolumeBytes, type VolumeUnit } from "@/lib/volume-units";
import { formatBytes } from "@/lib/utils";
import { assignablePlacementNodes } from "@/lib/node-utils";
import { credentialPasswordRejected } from "@/lib/credential-password";
import { generateCredentialPassword } from "@/lib/random-password";
import {
  isResellerProtocolAllowed,
  resolveActorProtocolCatalog,
  shopCatalogBlocksSubmit,
  unrestrictedShopCatalog,
  type OwnerShopCatalog,
} from "@/lib/reseller-scope";
import { ShopCatalogStatus } from "@/components/users/shop-catalog-status";
import { Dices } from "lucide-react";
import { useI18n } from "@/components/providers/i18n-provider";
import { useResellerScope } from "@/hooks/use-reseller-scope";
import { wireGuardConfigCount } from "@/lib/wireguard-configs";

const MAX_SIMULTANEOUS_CONNECTIONS = 10;

const EXPIRY_TYPE_OPTIONS = [
  { value: "none" as const, labelKey: "users.form.expiryNone" as const },
  { value: "duration_days" as const, labelKey: "users.form.expiryDuration" as const },
  { value: "fixed" as const, labelKey: "users.form.expiryFixed" as const },
  { value: "first_connection" as const, labelKey: "users.form.expiryFirstConnection" as const },
];

type FormValidationMessages = {
  usernameRequired: string;
  usernameFormat: string;
  selectNode: string;
  acPassword: string;
  l2tpPassword: string;
  expiryDays: string;
  expiryDate: string;
  selectNodePlacement: string;
  selectProtocol: string;
  volumeRequired: string;
  volumeExceedsRemaining: string;
  leftoverUnlimited: string;
  speedExceedsCap: string;
  speedBelowPrecision: string;
  speedExceedsMax: string;
  passwordShape: string;
  maxConnections: string;
};

const optionalCredential = z.string().max(256).optional().or(z.literal(""));

function buildSchema(
  isCreate: boolean,
  _user: User | undefined,
  msg: FormValidationMessages,
  requireVolume = false,
  remainingBytes: number | null = null,
  leftoverUnlimited = false,
  currentLimitBytes: number | null = null,
  maxSpeedKbps: number | null = null,
) {
  return z
    .object({
      username: z.string().superRefine((value, ctx) => {
        if (!/^[a-zA-Z0-9_-]{3,96}$/.test(value)) ctx.addIssue({ code: z.ZodIssueCode.custom, message: value.trim() ? msg.usernameFormat : msg.usernameRequired });
      }),
      openvpn_password: optionalCredential,
      anyconnect_password: optionalCredential,
      l2tp_password: optionalCredential,
      note: z.string().max(4000).optional(),
      data_limit_value: z.number().min(0).nullable().optional(),
      data_limit_unit: z.enum(["gb", "mb"]),
      speed_limit_value: z.number().min(0).nullable().optional(),
      speed_limit_unit: z.enum(["mbps", "kbps"]),
      max_connections: z.number().min(0).nullable().optional(),
      expiry_type: z.enum(["fixed", "duration_days", "first_connection", "none"]),
      expiry_days: z.number().int(msg.expiryDays).min(1, msg.expiryDays).max(3650, msg.expiryDays).nullable().optional(),
      expiry_date: z.string().optional().nullable(),
      openvpn_enabled: z.boolean(),
      wireguard_enabled: z.boolean(),
      anyconnect_enabled: z.boolean(),
      l2tp_ipsec_enabled: z.boolean(),
      is_active: z.boolean().optional(),
      node_ids: z.array(z.number()).min(1, msg.selectNode),
    })
    .superRefine((data, ctx) => {
    for (const path of ["openvpn_password", "anyconnect_password", "l2tp_password"] as const) {
      const pwd = data[path]?.trim() ?? "";
      const protocol = path === "l2tp_password" ? "l2tp" : path === "anyconnect_password" ? "anyconnect" : "openvpn";
      if (credentialPasswordRejected(protocol, pwd)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: msg.passwordShape,
          path: [path],
        });
      }
    }

    if (data.max_connections != null && (!Number.isInteger(data.max_connections) || data.max_connections < 1 || data.max_connections > MAX_SIMULTANEOUS_CONNECTIONS)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: msg.maxConnections,
        path: ["max_connections"],
      });
    }

    if (
      (data.expiry_type === "duration_days" || data.expiry_type === "first_connection") &&
      (data.expiry_days == null || data.expiry_days < 1)
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: msg.expiryDays,
        path: ["expiry_days"],
      });
    }

    if (data.expiry_type === "fixed" && !(data.expiry_date?.trim())) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: msg.expiryDate,
        path: ["expiry_date"],
      });
    }

    if (
      !data.node_ids ||
      data.node_ids.length < 1
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: msg.selectNodePlacement,
        path: ["node_ids"],
      });
    }

    if (
      !data.openvpn_enabled &&
      !data.wireguard_enabled &&
      !data.anyconnect_enabled &&
      !data.l2tp_ipsec_enabled
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: msg.selectProtocol,
        path: ["openvpn_enabled"],
      });
    }

    if (requireVolume && leftoverUnlimited && isCreate) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: msg.leftoverUnlimited,
        path: ["data_limit_value"],
      });
    } else if (
      requireVolume &&
      leftoverUnlimited &&
      !isCreate &&
      currentLimitBytes != null &&
      currentLimitBytes > 0
    ) {
      const bytes = resolveVolumeBytes(
        data.data_limit_value,
        data.data_limit_unit,
        currentLimitBytes,
      );
      if (bytes == null || bytes <= 0) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: msg.volumeRequired,
          path: ["data_limit_value"],
        });
      } else if (bytes > currentLimitBytes) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: msg.leftoverUnlimited,
          path: ["data_limit_value"],
        });
      }
    } else if (requireVolume && (data.data_limit_value == null || data.data_limit_value <= 0)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: msg.volumeRequired,
        path: ["data_limit_value"],
      });
    } else if (requireVolume && remainingBytes != null) {
      const bytes = resolveVolumeBytes(
        data.data_limit_value,
        data.data_limit_unit,
        currentLimitBytes,
      );
      if (bytes != null && bytes > remainingBytes) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: msg.volumeExceedsRemaining,
          path: ["data_limit_value"],
        });
      }
    }

    const requested = speedToApiPayload(data.speed_limit_value, data.speed_limit_unit).speed_limit_kbps;
    if ((data.speed_limit_value ?? 0) > 0 && requested == null) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: msg.speedBelowPrecision,
        path: ["speed_limit_value"],
      });
    } else if (requested != null && requested > MAX_SPEED_LIMIT_KBPS) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: msg.speedExceedsMax,
        path: ["speed_limit_value"],
      });
    } else if (maxSpeedKbps != null && maxSpeedKbps > 0 && requested != null && requested > maxSpeedKbps) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: msg.speedExceedsCap,
        path: ["speed_limit_value"],
      });
    }
  });
}

export type UserFormValues = z.infer<ReturnType<typeof buildSchema>> & {
  tiered_speed?: TieredSpeedConfig;
};

interface UserFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  mode: "create" | "edit";
  user?: User;
  loadNodes?: () => Promise<Node[]>;
  nodesScopeKey?: string;
  shopName?: string | null;
  shopCatalog?: OwnerShopCatalog;
  onRetryShopCatalog?: () => void;
  shopCatalogRetrying?: boolean;
  onSubmit: (values: UserFormValues) => Promise<void>;
  onResetTraffic?: () => Promise<void>;
  loading?: boolean;
  resettingTraffic?: boolean;
  goCapabilities?: { managedPolicies: boolean };
}

function defaultSpeed(user?: User) {
  const fromKbps = kbpsToSpeed(user?.speed_limit_kbps);
  return {
    speed_limit_value: fromKbps.value,
    speed_limit_unit: fromKbps.unit as SpeedUnit,
  };
}

function defaultVolume(user?: User) {
  const fromBytes = bytesToVolume(user?.data_limit_bytes);
  return {
    data_limit_value: fromBytes.value,
    data_limit_unit: fromBytes.unit as VolumeUnit,
  };
}

function defaultExpiry(user?: User) {
  if (!user) {
    return { expiry_type: "duration_days" as ExpiryType, expiry_days: 30, expiry_date: "" };
  }
  const expiry_type = inferExpiryType(user);
  if (user.expiry_type) return {
    expiry_type,
    expiry_days: user.expiry_days ?? null,
    expiry_date: user.expiry_date ? toDatetimeLocalValue(user.expiry_date) : "",
  };
  if (expiry_type === "none") {
    return { expiry_type, expiry_days: null, expiry_date: "" };
  }
  if (expiry_type === "first_connection") {
    return {
      expiry_type,
      expiry_days: user.expiry_duration_days ?? 30,
      expiry_date: "",
    };
  }
  return {
    expiry_type,
    expiry_days:
      expiry_type === "duration_days"
        ? (user.expiry_duration_days ?? expiryDaysRemainingSafe(user) ?? 30)
        : (user.expiry_duration_days ?? 30),
    expiry_date: toDatetimeLocalValue(user.expiry_date),
  };
}

function expiryDaysRemainingSafe(user: User): number | null {
  if (!user.expiry_date) return null;
  const ms = new Date(user.expiry_date).getTime() - Date.now();
  return Math.max(1, Math.ceil(ms / (24 * 60 * 60 * 1000)));
}

function defaultMaxConnections(user?: User) {
  if (!user) return null;
  return user.max_connections != null && user.max_connections > 0 ? user.max_connections : null;
}

function optionalNumberField(
  register: ReturnType<typeof useForm<UserFormValues>>["register"],
  name: "expiry_days",
) {
  return register(name, {
    setValueAs: (value: string) => {
      if (value === "" || value == null) return null;
      const n = Number(value);
      return Number.isNaN(n) ? null : n;
    },
  });
}

type LimitField = "data_limit_value" | "speed_limit_value" | "max_connections";
type LimitDraft = Partial<Record<LimitField, string>>;

function limitInputValue(current: number | null | undefined, draft: string | undefined) {
  if (draft !== undefined) return draft;
  if (current == null) return "";
  return String(current);
}

function limitDraftIncomplete(raw: string) {
  return raw === "." || raw.endsWith(".") || /^\d+\.\d*0$/.test(raw);
}

function defaultFormValues(user?: User): UserFormValues {
  return {
    username: user?.username ?? "",
    openvpn_password: "",
    anyconnect_password: "",
    l2tp_password: "",
    note: user?.note ?? "",
    ...defaultVolume(user),
    ...defaultSpeed(user),
    max_connections: defaultMaxConnections(user),
    ...defaultExpiry(user),
    openvpn_enabled: user?.openvpn_enabled ?? false,
    wireguard_enabled: user?.wireguard_enabled ?? false,
    anyconnect_enabled: user?.anyconnect_enabled ?? false,
    l2tp_ipsec_enabled: user?.l2tp_ipsec_enabled ?? false,
    is_active: user?.is_active ?? true,
    node_ids: [],
  };
}

function ProtocolCredentialFields({
  passwordLabel,
  passwordId,
  passwordRegister,
  passwordError,
  onGenerate,
  generateTitle,
}: {
  passwordLabel: string;
  passwordId: string;
  passwordRegister: ReturnType<typeof useForm<UserFormValues>>["register"];
  passwordError?: string;
  onGenerate?: () => void;
  generateTitle: string;
}) {
  return (
    <div className={styles.credentialBlock}>
      <div className="space-y-2">
        <Label htmlFor={passwordId}>{passwordLabel}</Label>
        <div className="flex items-center gap-2">
          <PasswordInput
            id={passwordId}
            autoComplete="new-password"
            spellCheck={false}
            className="min-w-0 flex-1 font-mono text-[13px] tracking-wide"
            {...passwordRegister(passwordId as keyof UserFormValues)}
          />
          {onGenerate ? (
            <Button
              type="button"
              variant="outline"
              size="icon"
              className={styles.generatePassword}
              onClick={onGenerate}
              title={generateTitle}
              aria-label={generateTitle}
            >
              <Dices className="h-3.5 w-3.5" aria-hidden />
            </Button>
          ) : null}
        </div>
        {passwordError ? <p className="text-xs text-destructive">{passwordError}</p> : null}
      </div>
    </div>
  );
}

export function UserFormDialog({
  open,
  onOpenChange,
  mode,
  user,
  loadNodes,
  nodesScopeKey,
  shopName,
  shopCatalog = unrestrictedShopCatalog(),
  onRetryShopCatalog,
  shopCatalogRetrying = false,
  onSubmit,
  onResetTraffic,
  loading,
  resettingTraffic,
  goCapabilities,
}: UserFormDialogProps) {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const isCreate = mode === "create";
  const { allowedProtocols, isReseller, scopeReady, me } = useResellerScope();
  const shopAllowedProtocols = shopCatalog.allowedProtocols;
  const shopCatalogBlocked = shopCatalogBlocksSubmit(shopCatalog);
  const catalogProtocols = useMemo(
    () => resolveActorProtocolCatalog(shopCatalog, allowedProtocols),
    [shopCatalog, allowedProtocols],
  );
  const requireVolume = isReseller && Boolean(me?.cap_allocation);
  const leftoverUnlimited =
    requireVolume && (me?.stats.unlimited_user_count ?? 0) > 0;
  const leftoverBlocksCreate = Boolean(isCreate && leftoverUnlimited);
  const currentLimitBytes =
    !isCreate && user?.data_limit_bytes && user.data_limit_bytes > 0
      ? user.data_limit_bytes
      : null;
  const maxSpeedKbps =
    isReseller && me?.speed_limit_kbps && me.speed_limit_kbps > 0 ? me.speed_limit_kbps : null;
  const remainingBytes = requireVolume && me?.traffic_pool_bytes
    ? Math.max(
        0,
        me.traffic_pool_bytes -
          me.stats.allocated_bytes +
          (currentLimitBytes ?? 0),
      )
    : null;
  const showOpenvpn =
    isResellerProtocolAllowed(catalogProtocols, "openvpn") ||
    Boolean(!isCreate && user?.openvpn_enabled);
  const showWireguard =
    isResellerProtocolAllowed(catalogProtocols, "wireguard") ||
    Boolean(!isCreate && user?.wireguard_enabled);
  const showAnyconnect =
    isResellerProtocolAllowed(catalogProtocols, "anyconnect") ||
    Boolean(!isCreate && user?.anyconnect_enabled);
  const showL2tp =
    isResellerProtocolAllowed(catalogProtocols, "l2tp") ||
    Boolean(!isCreate && user?.l2tp_ipsec_enabled);
  const showEmptyCatalogHint =
    !shopCatalogBlocked &&
    !showOpenvpn &&
    !showWireguard &&
    !showAnyconnect &&
    !showL2tp &&
    ((isReseller && scopeReady) || shopAllowedProtocols != null);
  const validationMsg = useMemo(
    () => ({
      usernameRequired: t("users.form.validation.usernameRequired"),
      usernameFormat: t("users.form.validation.usernameFormat"),
      selectNode: t("users.form.validation.selectNode"),
      acPassword: t("users.form.validation.acPassword"),
      l2tpPassword: t("users.form.validation.l2tpPassword"),
      expiryDays: t("users.form.validation.expiryDays"),
      expiryDate: t("users.form.validation.expiryDate"),
      selectNodePlacement: t("users.form.validation.selectNodePlacement"),
      selectProtocol: t("users.form.validation.selectProtocol"),
      volumeRequired: t("users.form.validation.volumeRequired"),
      volumeExceedsRemaining: t("users.form.validation.volumeExceedsRemaining", {
        remaining: remainingBytes == null ? "—" : formatBytes(remainingBytes),
      }),
      leftoverUnlimited: t("users.form.validation.leftoverUnlimited"),
      speedExceedsCap: t("users.form.validation.speedExceedsCap", {
        limit: maxSpeedKbps == null ? "—" : formatSpeedLimit(maxSpeedKbps),
      }),
      speedBelowPrecision: t("resellers.invalidSpeedLimit"),
      speedExceedsMax: t("users.form.validation.speedExceedsMax", {
        limit: formatSpeedLimit(MAX_SPEED_LIMIT_KBPS),
      }),
      passwordShape: t("users.form.validation.passwordShape"),
      maxConnections: t("users.form.validation.maxConnections"),
    }),
    [t, remainingBytes, maxSpeedKbps],
  );
  const schemaArgsRef = useRef({
    isCreate,
    user,
    validationMsg,
    requireVolume,
    remainingBytes,
    leftoverUnlimited,
    currentLimitBytes,
    maxSpeedKbps,
  });
  schemaArgsRef.current = {
    isCreate,
    user,
    validationMsg,
    requireVolume,
    remainingBytes,
    leftoverUnlimited,
    currentLimitBytes,
    maxSpeedKbps,
  };
  const expiryTypeOptions = useMemo(
    () => EXPIRY_TYPE_OPTIONS.map((o) => ({ value: o.value, label: t(o.labelKey) })),
    [t],
  );
  const form = useForm<UserFormValues>({
    resolver: (values, context, options) => {
      const args = schemaArgsRef.current;
      return zodResolver(
        buildSchema(
          args.isCreate,
          args.user,
          args.validationMsg,
          args.requireVolume,
          args.remainingBytes,
          args.leftoverUnlimited,
          args.currentLimitBytes,
          args.maxSpeedKbps,
        ),
      )(values, context, options);
    },
    defaultValues: defaultFormValues(user),
  });
  const [nodesLoading, setNodesLoading] = useState(false);
  const [nodesReady, setNodesReady] = useState(false);
  const [nodesLoadError, setNodesLoadError] = useState<string | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [tieredSpeed, setTieredSpeed] = useState<TieredSpeedConfig>(() => defaultTieredSpeedConfig(user?.tiered_speed));
  const [tieredTouched, setTieredTouched] = useState(false);
  const [limitDraft, setLimitDraft] = useState<LimitDraft>({});
  const nodesInitKeyRef = useRef<string | null>(null);

  useEffect(() => {
    if (!open || !isReseller) return;
    void queryClient.invalidateQueries({ queryKey: ["reseller-me"] });
  }, [open, isReseller, queryClient]);

  const nodesQuery = useQuery({
    queryKey: ["user-form-nodes", isCreate ? "create" : user?.id ?? "edit", nodesScopeKey ?? "default"],
    queryFn: loadNodes ?? (() => nodesApi.list({ assignable: true })),
    staleTime: 30_000,
    enabled: open,
    refetchOnWindowFocus: false,
    retry: 1,
  });
  const edgeNodes = useMemo(
    () => assignablePlacementNodes(nodesQuery.data ?? []),
    [nodesQuery.data],
  );
  const showNodesSection =
    nodesQuery.isLoading ||
    nodesLoading ||
    Boolean(nodesLoadError) ||
    nodesQuery.isError ||
    edgeNodes.length > 0;

  useEffect(() => {
    if (!open) {
      nodesInitKeyRef.current = null;
      return;
    }
    if (isReseller && !scopeReady) return;
    form.reset(defaultFormValues(user));
    setSubmitError(null);
    setLimitDraft({});
    setTieredSpeed(defaultTieredSpeedConfig(user?.tiered_speed));
    setTieredTouched(false);
    if (isCreate && goCapabilities && !goCapabilities.managedPolicies) form.setValue("expiry_type", "none");
    setNodesReady(false);
    setNodesLoadError(null);
    nodesInitKeyRef.current = null;
    // eslint-disable-next-line react-hooks/exhaustive-deps -- intentional: avoid mid-edit wipe on user object refresh
  }, [open, user?.id, isCreate, form, isReseller, scopeReady]);

  useEffect(() => {
    if (!open) return;
    const key = `${isCreate ? "create" : String(user?.id ?? "edit")}:${nodesScopeKey ?? "default"}`;
    const userId = user?.id;
    if (nodesInitKeyRef.current === key) return;

    if (nodesQuery.isError) {
      setNodesLoadError(t("users.form.nodesLoadError"));
      setNodesReady(false);
      setNodesLoading(false);
      return;
    }
    if (nodesQuery.isLoading || !nodesQuery.data) {
      setNodesReady(false);
      return;
    }

    let cancelled = false;
    setNodesLoading(true);
    setNodesLoadError(null);
    (async () => {
      try {
        if (isCreate) {
          form.setValue("node_ids", []);
        } else if (userId != null) {
          const assigned = await usersApi.listNodes(userId);
          if (cancelled) return;
          form.setValue(
            "node_ids",
            assigned.map((n) => n.id),
          );
        }
        if (cancelled) return;
        nodesInitKeyRef.current = key;
        setNodesReady(true);
      } catch {
        if (!cancelled) {
          nodesInitKeyRef.current = null;
          setNodesLoadError(t("users.form.nodesAssignError"));
          setNodesReady(false);
        }
      } finally {
        if (!cancelled) setNodesLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [
    open,
    user?.id,
    isCreate,
    form,
    nodesQuery.data,
    nodesQuery.isLoading,
    nodesQuery.isError,
    nodesScopeKey,
    t,
  ]);

  const selectedNodeIds = form.watch("node_ids") ?? [];

  function toggleNode(nodeId: number, checked: boolean) {
    const current = form.getValues("node_ids") ?? [];
    form.setValue(
      "node_ids",
      checked ? [...current, nodeId] : current.filter((id) => id !== nodeId),
    );
  }

  function onLimitChange(name: LimitField, event: ChangeEvent<HTMLInputElement>) {
    const raw = event.target.value;
    if (raw !== "" && !/^\d*\.?\d*$/.test(raw)) return;
    const incomplete = limitDraftIncomplete(raw);
    setLimitDraft((prev) => {
      if (incomplete) return { ...prev, [name]: raw };
      if (prev[name] === undefined) return prev;
      const next = { ...prev };
      delete next[name];
      return next;
    });
    const parsed = raw === "" || raw === "." ? null : Number(raw);
    form.setValue(name, parsed != null && Number.isFinite(parsed) ? parsed : null, {
      shouldDirty: true,
      shouldValidate: true,
    });
  }
  function clearLimitDraft(name: LimitField) {
    setLimitDraft((prev) => {
      if (prev[name] === undefined) return prev;
      const next = { ...prev };
      delete next[name];
      return next;
    });
  }
  const volumeValue = form.watch("data_limit_value");
  const speedValue = form.watch("speed_limit_value");
  const connectionsValue = form.watch("max_connections");
  const volumeUnit = form.watch("data_limit_unit");
  const speedUnit = form.watch("speed_limit_unit");
  const expiryType = form.watch("expiry_type");
  const openvpnEnabled = form.watch("openvpn_enabled");
  const anyconnectEnabled = form.watch("anyconnect_enabled");
  const l2tpEnabled = form.watch("l2tp_ipsec_enabled");
  const errors = form.formState.errors;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent initialFocus="content" data-users-modal="form" className={`apd-neo-tokens min-h-0 overflow-hidden ${shellStyles.dialog} ${styles.dialog}`}>
        <DialogHeader className={styles.dialogHeader}>
          <DialogTitle>
            {isCreate
              ? t("users.form.createTitle")
              : t("users.form.editTitle", { username: user?.username ?? "" })}
          </DialogTitle>
          <DialogDescription>
            {shopName
              ? t(isCreate ? "users.form.descriptionShop" : "users.form.descriptionShopEdit", {
                  name: shopName,
                })
              : t("users.form.description")}
          </DialogDescription>
        </DialogHeader>
        <form
          className={styles.editorForm}
          onSubmit={form.handleSubmit(async (values) => {
            setSubmitError(null);
            const canUseTiered = !isReseller || Boolean(me?.allow_tiered_speed);
            const baseKbps = speedToApiPayload(values.speed_limit_value, values.speed_limit_unit).speed_limit_kbps;
            const capCandidates = [maxSpeedKbps, baseKbps].filter((v): v is number => v != null && v > 0);
            const effectiveMaxTierMbps = capCandidates.length ? Math.floor(Math.min(...capCandidates) / 1000) : null;
            if (canUseTiered && tieredSpeed.enabled) {
              const tierErr = validateTieredSpeedConfig(tieredSpeed, effectiveMaxTierMbps);
              if (tierErr === "non_decreasing_speed") {
                setSubmitError(t("tieredSpeed.decreasingError"));
                return;
              }
              if (tierErr === "exceeds_max_speed") {
                setSubmitError(t("tieredSpeed.exceedsMaxSpeedError", { max: effectiveMaxTierMbps ?? 0 }));
                return;
              }
              if (tierErr) {
                setSubmitError(t("tieredSpeed.invalidTiersError"));
                return;
              }
            }
            const tieredPayload = !canUseTiered
              ? undefined
              : tieredSpeed.enabled
                ? {
                    ...tieredSpeed,
                    preset_id: isReseller ? null : tieredSpeed.preset_id,
                    tiers: [...tieredSpeed.tiers].sort((a, b) => a.threshold - b.threshold),
                  }
                : tieredTouched || user?.tiered_speed?.enabled
                  ? { ...tieredSpeed, preset_id: isReseller ? null : tieredSpeed.preset_id, enabled: false }
                  : undefined;
            const payload: UserFormValues = isCreate
              ? {
                  ...values,
                  ...(tieredPayload ? { tiered_speed: tieredPayload } : {}),
                  openvpn_enabled: values.openvpn_enabled && showOpenvpn,
                  wireguard_enabled: values.wireguard_enabled && showWireguard,
                  anyconnect_enabled: values.anyconnect_enabled && showAnyconnect,
                  l2tp_ipsec_enabled: values.l2tp_ipsec_enabled && showL2tp,
                }
              : {
                  ...values,
                  is_active: form.formState.touchedFields.is_active ? values.is_active : undefined,
                  ...(tieredPayload ? { tiered_speed: tieredPayload } : {}),
                };
            try {
              await onSubmit(payload);
              onOpenChange(false);
            } catch (error) {
              setSubmitError(error instanceof Error ? error.message : t("errors.requestFailed"));
            }
          })}
        >
          <div className={styles.dialogBody}>
          {submitError ? <p role="alert" className="text-sm text-destructive">{submitError}</p> : null}
          {goCapabilities && !goCapabilities.managedPolicies ? <p className="text-xs text-muted-foreground">{t("go.policyUnavailable")}</p> : null}
          <section className={styles.formPanel} aria-label={t("users.columns.account")}>
          <h3 className={styles.sectionHeading}>{t("users.columns.account")}</h3>
          <DialogSelectGroup>
          <div className={styles.formGrid}>
            <div className="space-y-2 sm:col-span-2">
              <Label htmlFor="username">{t("users.form.username")}</Label>
              <Input id="username" {...form.register("username")} disabled={!isCreate} aria-invalid={Boolean(errors.username)} aria-describedby={errors.username ? "username-error" : undefined} />
              {errors.username?.message ? <p id="username-error" role="alert" className="text-sm text-destructive">{errors.username.message}</p> : null}
            </div>
            <div className="space-y-2">
              <Label htmlFor="data_limit_value">{t("users.form.volumeLimit")}</Label>
              <QuantityWithUnit
                unit={
                  <UnitSegment
                    ariaLabel={t("units.volumeUnit")}
                    value={volumeUnit}
                    onChange={(v) => form.setValue("data_limit_unit", v as VolumeUnit)}
                    options={[
                      { value: "gb", label: "GB" },
                      { value: "mb", label: "MB" },
                    ]}
                  />
                }
              >
                <Input
                  id="data_limit_value"
                  disabled={Boolean(goCapabilities && !goCapabilities.managedPolicies)}
                  inputMode="decimal"
                  autoComplete="off"
                  enterKeyHint="done"
                  placeholder={
                    requireVolume
                      ? t("users.form.volumeRequiredPlaceholder")
                      : t("users.form.unlimitedPlaceholder")
                  }
                  name="data_limit_value"
                  value={limitInputValue(volumeValue, limitDraft.data_limit_value)}
                  onChange={(event) => onLimitChange("data_limit_value", event)}
                  onBlur={() => clearLimitDraft("data_limit_value")}
                />
              </QuantityWithUnit>
              <p className="text-xs text-muted-foreground">
                {leftoverUnlimited
                  ? t("users.form.validation.leftoverUnlimited")
                  : requireVolume
                    ? remainingBytes == null
                      ? t("users.form.volumeRequiredHint")
                      : t("users.form.volumeRemainingHint", { remaining: formatBytes(remainingBytes) })
                    : t("users.form.unlimitedHint")}
              </p>
              {leftoverUnlimited && remainingBytes != null && !leftoverBlocksCreate ? (
                <p className="text-xs text-muted-foreground">
                  {t("users.form.volumeRemainingHint", { remaining: formatBytes(remainingBytes) })}
                </p>
              ) : null}
              {errors.data_limit_value?.message ? (
                <p className="text-sm text-destructive">{String(errors.data_limit_value.message)}</p>
              ) : null}
            </div>
            <div className="space-y-2">
              <Label htmlFor="speed_limit_value">{t("users.form.speedLimit")}</Label>
              <QuantityWithUnit
                unit={
                  <UnitSegment
                    ariaLabel={t("units.speedUnit")}
                    value={speedUnit}
                    onChange={(v) => form.setValue("speed_limit_unit", v as SpeedUnit)}
                    options={[
                      { value: "mbps", label: t("units.mbpsShort") },
                      { value: "kbps", label: t("units.kbpsShort") },
                    ]}
                  />
                }
              >
                <Input
                  id="speed_limit_value"
                  disabled={Boolean(goCapabilities && !goCapabilities.managedPolicies)}
                  inputMode="decimal"
                  autoComplete="off"
                  enterKeyHint="done"
                  placeholder={
                    maxSpeedKbps
                      ? t("users.form.speedCapPlaceholder", { limit: formatSpeedLimit(maxSpeedKbps) })
                      : t("users.form.unlimitedPlaceholder")
                  }
                  name="speed_limit_value"
                  value={limitInputValue(speedValue, limitDraft.speed_limit_value)}
                  onChange={(event) => onLimitChange("speed_limit_value", event)}
                  onBlur={() => clearLimitDraft("speed_limit_value")}
                />
              </QuantityWithUnit>
              <p className="text-xs text-muted-foreground">
                {maxSpeedKbps
                  ? t("users.form.speedCapHint", { limit: formatSpeedLimit(maxSpeedKbps) })
                  : t("users.form.speedUnlimitedHint")}
              </p>
              {errors.speed_limit_value?.message ? (
                <p className="text-sm text-destructive">{String(errors.speed_limit_value.message)}</p>
              ) : null}
            </div>
            {isReseller && me?.tiered_speed?.enabled ? (
              <div className="sm:col-span-2 rounded-[10px] border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300">
                {t("tieredSpeed.resellerEnforcedNotice")}
              </div>
            ) : null}
            {!isReseller || me?.allow_tiered_speed ? (
              <UserTieredSpeedSection
                value={tieredSpeed}
                hasFiniteVolume={volumeValue != null && volumeValue > 0}
                disabled={Boolean(goCapabilities && !goCapabilities.managedPolicies)}
                open={open}
                allowPresets={!isReseller}
                maxSpeedMbps={(() => {
                  const baseKbps = speedToApiPayload(speedValue, form.watch("speed_limit_unit")).speed_limit_kbps;
                  const caps = [maxSpeedKbps, baseKbps].filter((v): v is number => v != null && v > 0);
                  return caps.length ? Math.floor(Math.min(...caps) / 1000) : null;
                })()}
                onChange={(next) => {
                  setTieredSpeed(next);
                  setTieredTouched(true);
                }}
              />
            ) : null}
            <div className="space-y-2">
              <Label htmlFor="max_connections">{t("users.form.maxConnections")}</Label>
              <Input
                id="max_connections"
                type="number"
                min={1}
                max={MAX_SIMULTANEOUS_CONNECTIONS}
                placeholder={t("users.form.unlimitedPlaceholder")}
                name="max_connections"
                value={limitInputValue(connectionsValue, limitDraft.max_connections)}
                onChange={(event) => onLimitChange("max_connections", event)}
                onBlur={() => clearLimitDraft("max_connections")}
              />
              <p className="text-xs text-muted-foreground">{t("users.form.connectionCapHint")}</p>
              {form.watch("wireguard_enabled") ? (
                <p className="text-xs text-muted-foreground">{t("users.form.wireguardConfigs", { count: wireGuardConfigCount(connectionsValue) })}</p>
              ) : null}
              {errors.max_connections?.message ? (
                <p className="text-sm text-destructive">{String(errors.max_connections.message)}</p>
              ) : null}
            </div>
            <div className="space-y-2">
              <Label>{t("users.form.expiry")}</Label>
              <DialogSelect
                portalled={false}
                disabled={Boolean(goCapabilities && !goCapabilities.managedPolicies)}
                value={expiryType}
                options={expiryTypeOptions}
                onValueChange={(v) => form.setValue("expiry_type", v)}
              />
            </div>
            {expiryType === "duration_days" && (
              <div className="space-y-2">
                <Label htmlFor="expiry_days">{t("users.form.days")}</Label>
                <Input id="expiry_days" type="number" {...optionalNumberField(form.register, "expiry_days")} aria-invalid={Boolean(errors.expiry_days)} aria-describedby={errors.expiry_days ? "expiry_days-error" : undefined} />
                {errors.expiry_days?.message ? <p id="expiry_days-error" role="alert" className="text-sm text-destructive">{errors.expiry_days.message}</p> : null}
              </div>
            )}
            {expiryType === "first_connection" && (
              <div className="space-y-2">
                <Label htmlFor="expiry_days_fc">{t("users.form.daysAfterFirstConnect")}</Label>
                <Input id="expiry_days_fc" type="number" {...optionalNumberField(form.register, "expiry_days")} aria-invalid={Boolean(errors.expiry_days)} aria-describedby={errors.expiry_days ? "expiry_days_fc-error" : undefined} />
                {errors.expiry_days?.message ? <p id="expiry_days_fc-error" role="alert" className="text-sm text-destructive">{errors.expiry_days.message}</p> : null}
              </div>
            )}
            {expiryType === "fixed" && (
              <div className="space-y-2 sm:col-span-2">
                <Label htmlFor="expiry_date">{t("users.form.expiryDate")}</Label>
                <Input id="expiry_date" type="datetime-local" step="1" {...form.register("expiry_date")} aria-invalid={Boolean(errors.expiry_date)} aria-describedby={errors.expiry_date ? "expiry_date-error" : undefined} />
                {errors.expiry_date?.message ? <p id="expiry_date-error" role="alert" className="text-sm text-destructive">{errors.expiry_date.message}</p> : null}
                <DisplayTimePreview value={form.watch("expiry_date")} />
                <p className="text-xs text-muted-foreground">{t("users.form.expiryDateHint")}</p>
              </div>
            )}
            <div className="space-y-2 sm:col-span-2">
              <Label htmlFor="note">{t("users.form.internalNote")}</Label>
              <Textarea
                id="note"
                rows={2}
                placeholder={t("users.form.notePlaceholder")}
                {...form.register("note")}
              />
            </div>
          </div>
          </DialogSelectGroup>
          </section>

          <div className={styles.formPanel}>
            <p className="text-sm font-medium">{t("users.form.protocols")}</p>
            <ShopCatalogStatus
              pending={shopCatalog.pending}
              failed={shopCatalog.failed}
              loadingText={t("users.form.shopCatalogLoading")}
              errorText={t("users.form.shopCatalogError")}
              onRetry={onRetryShopCatalog}
              retrying={shopCatalogRetrying}
            />
            {showEmptyCatalogHint ? (
              <p className="text-sm text-destructive">
                {shopAllowedProtocols != null
                  ? t("users.form.noShopProtocols")
                  : t("users.form.noResellerProtocols")}
              </p>
            ) : null}
            <div className={styles.protocolChoices}>
              {showOpenvpn ? (
              <div className={styles.protocolCard} data-protocol-card="openvpn">
              <label className="flex items-center gap-2 text-sm">
                <Checkbox
                  checked={form.watch("openvpn_enabled")}
                  onCheckedChange={(v) => form.setValue("openvpn_enabled", Boolean(v))}
                />
                OpenVPN
              </label>
            {showOpenvpn && openvpnEnabled ? (
              <ProtocolCredentialFields
                passwordLabel={t("users.form.openvpnPassword")}
                passwordId="openvpn_password"
                passwordRegister={form.register}
                passwordError={errors.openvpn_password?.message}
                generateTitle={t("users.form.generatePassword")}
                onGenerate={() =>
                  form.setValue("openvpn_password", generateCredentialPassword(), {
                    shouldDirty: true,
                    shouldValidate: true,
                  })
                }
              />
            ) : null}

              </div>
              ) : null}
              {showWireguard ? (
              <div className={styles.protocolCard} data-protocol-card="wireguard">
              <label className="flex items-center gap-2 text-sm">
                <Checkbox
                  checked={form.watch("wireguard_enabled")}
                  onCheckedChange={(v) => form.setValue("wireguard_enabled", Boolean(v))}
                />
                WireGuard
              </label>
              </div>
              ) : null}
            {showAnyconnect ? (
            <div className={styles.protocolCard} data-protocol-card="anyconnect">
              <label className="flex items-center gap-2 text-sm">
                <Checkbox
                  checked={anyconnectEnabled}
                  onCheckedChange={(v) => form.setValue("anyconnect_enabled", Boolean(v))}
                />
                {protocolLabel("anyconnect")}
              </label>
              {anyconnectEnabled ? (
                <ProtocolCredentialFields
                  passwordLabel={t("users.form.acPassword")}
                  passwordId="anyconnect_password"
                  passwordRegister={form.register}
                  passwordError={errors.anyconnect_password?.message}
                  generateTitle={t("users.form.generatePassword")}
                  onGenerate={() =>
                    form.setValue("anyconnect_password", generateCredentialPassword(), {
                      shouldDirty: true,
                      shouldValidate: true,
                    })
                  }
                />
              ) : null}
            </div>
            ) : null}

            {showL2tp ? (
            <div className={styles.protocolCard} data-protocol-card="l2tp_ipsec">
              <label className="flex items-center gap-2 text-sm">
                <Checkbox
                  checked={l2tpEnabled}
                  onCheckedChange={(v) => form.setValue("l2tp_ipsec_enabled", Boolean(v))}
                />
                L2TP/IPsec
              </label>
              {l2tpEnabled ? (
                <ProtocolCredentialFields
                  passwordLabel={t("users.form.l2tpPassword")}
                  passwordId="l2tp_password"
                  passwordRegister={form.register}
                  passwordError={errors.l2tp_password?.message}
                  generateTitle={t("users.form.generatePassword")}
                  onGenerate={() =>
                    form.setValue("l2tp_password", generateCredentialPassword(), {
                      shouldDirty: true,
                      shouldValidate: true,
                    })
                  }
                />
              ) : null}
            </div>
            ) : null}
            </div>
          {errors.openvpn_enabled?.message ? (
            <p className="text-sm text-destructive">{String(errors.openvpn_enabled.message)}</p>
          ) : null}
          </div>

          {showNodesSection ? (
          <div className={styles.formPanel}>
            <p className="text-sm font-medium">{t("users.form.nodes")}</p>
            <p className="text-xs text-muted-foreground">{t("users.form.nodesHint")}</p>
            {nodesQuery.isLoading || nodesLoading ? (
              <p className="text-sm text-muted-foreground">{t("users.form.loadingNodes")}</p>
            ) : nodesLoadError || nodesQuery.isError ? (
              <div className="space-y-2">
                <p className="text-sm text-destructive">
                  {nodesLoadError ??
                    (nodesQuery.error instanceof Error
                      ? nodesQuery.error.message
                      : t("users.form.nodesLoadError"))}
                </p>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    nodesInitKeyRef.current = null;
                    setNodesReady(false);
                    setNodesLoadError(null);
                    void nodesQuery.refetch();
                  }}
                >
                  {t("common.retry")}
                </Button>
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                {edgeNodes.map((node) => (
                  <label
                    key={node.id}
                    className={styles.choiceCard}
                  >
                    <Checkbox
                      checked={selectedNodeIds.includes(node.id)}
                      onCheckedChange={(v) => toggleNode(node.id, v === true)}
                    />
                    <span className="truncate">
                      {node.display_name || node.name}
                      {node.is_panel_host ? ` ${t("users.form.panelHost")}` : ""}
                    </span>
                  </label>
                ))}
              </div>
            )}
            {errors.node_ids?.message ? (
              <p className="text-sm text-destructive">{String(errors.node_ids.message)}</p>
            ) : null}
          </div>
          ) : null}

          {!isCreate && (
            <div className={styles.accountControls}>
              <label className="flex items-center gap-2 text-sm">
                <Checkbox
                  checked={form.watch("is_active")}
                  onCheckedChange={(v) => form.setValue("is_active", Boolean(v), { shouldTouch: true })}
                />
                {t("users.form.accountActive")}
              </label>
              {onResetTraffic && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={resettingTraffic || loading}
                  onClick={() => void onResetTraffic()}
                >
                  {resettingTraffic ? t("users.dialogs.resetting") : t("users.resetTraffic")}
                </Button>
              )}
            </div>
          )}

          </div>
          <div className={styles.dialogActions}>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              {t("common.cancel")}
            </Button>
            <Button
              type="submit"
              disabled={
                loading ||
                shopCatalogBlocked ||
                nodesLoading ||
                !nodesReady ||
                nodesQuery.isLoading ||
                (isReseller && !scopeReady) ||
                leftoverBlocksCreate
              }
            >
              {loading ? t("users.form.saving") : isCreate ? t("users.form.create") : t("users.form.saveChanges")}
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export { formValuesToUserPayload } from "@/lib/user-form-payload";
