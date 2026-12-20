"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ChevronDown,
  ChevronUp,
  Copy,
  Eye,
  EyeOff,
  FileCode2,
  Loader2,
  RefreshCw,
  Save,
  Shield,
} from "lucide-react";
import { toast } from "sonner";
import { ApiError } from "@/lib/api/client";
import { PROTOCOL_PSK_TIMEOUT_MS, PROTOCOL_SETTINGS_TIMEOUT_MS } from "@/lib/api/timeout";
import { nodesApi, settingsApi, systemApi } from "@/lib/api/endpoints";
import { protocolBadge } from "@/lib/protocol-labels";
import { renderOpenVPNFilename, renderWireGuardFilename } from "@/lib/config-filename";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { ErrorState } from "@/components/enterprise/error-state";
import {
  canReadNodes,
  canRestartServices,
  canSaveRawProtocolConfig,
} from "@/lib/permissions";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { DialogSelect } from "@/components/ui/dropdown-select";
import { mergeProtocolStatus, protocolEndpointMatches } from "./protocol-settings-refresh";
import { nodeDisplayName } from "@/lib/node-utils";
import { copyTextToClipboard } from "@/lib/copy-text";
import type { ProtocolId, ProtocolListResponse, ProtocolSettingsRead, PskRotationProgress } from "@/types/api";

const PROTOCOL_ORDER: ProtocolId[] = ["openvpn", "wireguard", "anyconnect", "l2tp"];

const SERVICE_IDS: Record<ProtocolId, string> = {
  openvpn: "openvpn",
  wireguard: "wireguard",
  anyconnect: "anyconnect",
  l2tp: "l2tp",
};

const RESTART_WATCH_LIMIT_MS = 30_000;
type ProtocolScope = { kind: "panel" } | { kind: "node"; nodeId: number };
type Translate = ReturnType<typeof useI18n>["t"];

function protocolsQueryKey(scope: ProtocolScope) {
  return scope.kind === "panel"
    ? (["settings", "protocols"] as const)
    : (["nodes", scope.nodeId, "protocol-settings"] as const);
}

function statusTone(status: string): string {
  if (status === "active") return "text-success";
  if (status === "failed") return "text-destructive";
  return "text-muted-foreground";
}

function statusLabel(status: string, t: Translate): string {
  if (status === "active") return t("settingsProtocols.statusRunning");
  if (status === "activating") return t("settingsProtocols.statusRestarting");
  if (status === "inactive") return t("settingsProtocols.statusStopped");
  if (status === "not_installed") return t("settingsProtocols.statusNotInstalled");
  if (status === "failed") return t("settingsProtocols.statusFailed");
  return status;
}

function patchProtocolsCache(
  client: ReturnType<typeof useQueryClient>,
  protocol: ProtocolId,
  settings: ProtocolSettingsRead,
  scope: ProtocolScope,
) {
  client.setQueryData<ProtocolListResponse>(protocolsQueryKey(scope), (old) => {
    if (!old?.protocols?.length) return old;
    return {
      protocols: old.protocols.map((item) => (item.protocol === protocol ? settings : item)),
    };
  });
}

function ProtocolCard({
  data,
  scope,
  onPatched,
  onStatus,
  rotationProgress,
  rotationUnavailable,
}: {
  data: ProtocolSettingsRead;
  scope: ProtocolScope;
  onPatched: (protocol: ProtocolId, settings: ProtocolSettingsRead, options?: { pskOnly?: boolean }) => void;
  onStatus: (protocol: ProtocolId, status: ProtocolSettingsRead) => void;
  rotationProgress?: PskRotationProgress | null;
  rotationUnavailable: boolean;
}) {
  const { t } = useI18n();
  const scopeNodeId = scope.kind === "node" ? scope.nodeId : null;
  const [ipsecPsk, setIpsecPsk] = useState("");
  const [pskAttempted, setPskAttempted] = useState(false);
  const [port, setPort] = useState(String(data.port ?? ""));
  const [portTcp, setPortTcp] = useState(String(data.port_tcp ?? 41195));
  const [portUdp, setPortUdp] = useState(String(data.port_udp ?? data.port ?? ""));
  const [transport, setTransport] = useState<"udp" | "tcp" | "both">(data.transport ?? "udp");
  const [configTab, setConfigTab] = useState<"primary" | "secondary">("primary");
  const [configName, setConfigName] = useState(data.config_name ?? "");
  const [savingConfigName, setSavingConfigName] = useState(false);
  const [configOpen, setConfigOpen] = useState(false);
  const [configText, setConfigText] = useState(data.config_content);
  const [secondaryText, setSecondaryText] = useState(data.secondary_config_content ?? "");
  const [restartOnSave, setRestartOnSave] = useState(true);
  const mutationGeneration = useRef(0);
  const pskGeneration = useRef(0);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; mutationGeneration.current += 1; pskGeneration.current += 1; };
  }, []);
  const [savingQuick, setSavingQuick] = useState(false);
  const [savingConfig, setSavingConfig] = useState(false);
  const [restarting, setRestarting] = useState(false);
  const [showCurrentPsk, setShowCurrentPsk] = useState(true);
  const [showNewPsk, setShowNewPsk] = useState(false);
  const permissions = useAdminSession()?.permissions;
  const canEditConfig = canSaveRawProtocolConfig(permissions);
  const canRestart = canRestartServices(permissions);
  const saveLocked = !canEditConfig || savingQuick || savingConfig || savingConfigName;
  const [rotation, setRotation] = useState<PskRotationProgress | null>(null);
  const watchingRotation = useRef<string | null>(null);
  const pskReadback = useRef<{ id: string; sequence: number; targetId: number | null; generation: number; started: boolean } | null>(null);
  const rotationClient = useQueryClient();
  useEffect(() => {
    const observed = rotationProgress;
    if (data.protocol !== "l2tp") return;
    if (!observed || (observed.sequence ?? 0) < (rotation?.sequence ?? 0)) return;
    setRotation(observed);
    if (pskReadback.current && (pskReadback.current.id !== observed.id
      || pskReadback.current.sequence !== (observed.sequence ?? 0))) pskReadback.current = null;
    if (watchingRotation.current && watchingRotation.current !== observed.id) {
      watchingRotation.current = null;
      toast.info(t("settingsProtocols.pskSuperseded"));
      return;
    }
    if (watchingRotation.current !== observed.id) return;
    if (observed.status === "applied") {
      watchingRotation.current = null;
      toast.success(t("settingsProtocols.pskUpdated"));
    } else if (observed.status === "superseded") {
      watchingRotation.current = null;
      toast.info(t("settingsProtocols.pskSuperseded"));
    }
  }, [rotationProgress, rotation, data.protocol, t]);

  useEffect(() => {
    const selected = pskReadback.current;
    if (!selected || selected.started || !rotation || rotation.id !== selected.id
      || (rotation.sequence ?? 0) !== selected.sequence) return;
    const applied = selected.targetId != null
      ? rotation.hosts.some((host) => host.node_id === selected.targetId && host.status === "applied")
      : rotation.status === "applied";
    if (!applied) return;
    selected.started = true;
    void (scopeNodeId != null ? nodesApi.protocolSettings(scopeNodeId, "l2tp")
      : settingsApi.protocol("l2tp")).then((settings) => {
      if (!mounted.current || selected !== pskReadback.current || selected.generation !== pskGeneration.current) return;
      onPatched("l2tp", settings, { pskOnly: true });
    }).catch(() => {
      if (mounted.current && selected === pskReadback.current) toast.warning(t("settingsProtocols.pskProgressUnavailable"));
    });
  }, [rotation, scopeNodeId, onPatched, t]);

  useEffect(() => {
    setPort(String(data.port ?? ""));
    setPortTcp(String(data.port_tcp ?? 41195));
    setPortUdp(String(data.port_udp ?? data.port ?? ""));
    setTransport(data.transport ?? "udp");
    setConfigName(data.config_name ?? "");
    setConfigText(data.config_content);
    setSecondaryText(data.secondary_config_content ?? "");
    if (!data.secondary_config_path) setConfigTab("primary");
  }, [data.port, data.port_tcp, data.port_udp, data.transport, data.config_name, data.config_content, data.secondary_config_content, data.secondary_config_path]);

  const latest = useRef({ data, onStatus, t });
  latest.current = { data, onStatus, t };
  useEffect(() => {
    if (data.service_status !== "activating" || savingQuick || savingConfig || restarting) return;
    const generation = mutationGeneration.current;
    const started = Date.now();
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let wake: (() => void) | undefined;
    const current = () => !cancelled && mounted.current && generation === mutationGeneration.current;
    void (async () => {
      while (current() && Date.now() - started < RESTART_WATCH_LIMIT_MS) {
        try {
          const options = { statusOnly: true,
            timeoutMs: Math.min(5_000, Math.max(1, RESTART_WATCH_LIMIT_MS - (Date.now() - started))) };
          const observed = scopeNodeId != null
            ? await nodesApi.protocolSettings(scopeNodeId, data.protocol, options)
            : await settingsApi.protocol(data.protocol, options);
          if (!current()) return;
          const desired = latest.current.data;
          const confirmed = observed.service_status === "active" && protocolEndpointMatches(desired, observed);
          const terminal = observed.service_status === "failed" || observed.service_status === "not_installed";
          latest.current.onStatus(data.protocol, {
            ...observed, service_status: confirmed || terminal ? observed.service_status : "activating",
          });
          if (confirmed) {
            toast.success(latest.current.t("settingsProtocols.confirmRunning", { label: desired.label }));
            return;
          }
          if (terminal) {
            toast.error(latest.current.t("settingsProtocols.confirmStartFailed", { label: desired.label }), {
              description: latest.current.t("settingsProtocols.confirmStartFailedHint", { status: observed.service_status }),
            });
            return;
          }
        } catch {
        }
        if (!current()) return;
        const elapsed = Date.now() - started;
        await new Promise<void>((resolve) => {
          wake = resolve;
          timer = globalThis.setTimeout(resolve, Math.min(elapsed < 2_000 ? 250 : 1_000, Math.max(1, RESTART_WATCH_LIMIT_MS - elapsed)));
        });
      }
      if (current()) toast.warning(latest.current.t("settingsProtocols.confirmStatusFailed", { label: latest.current.data.label }), {
        description: latest.current.t("settingsProtocols.confirmStatusHint"), duration: 12_000,
      });
    })();
    return () => { cancelled = true; if (timer) clearTimeout(timer); wake?.(); };
  }, [data.protocol, data.service_status, savingQuick, savingConfig, restarting,
    scopeNodeId]);

  const dirtyConfig =
    configText !== data.config_content ||
    (data.secondary_config_path != null &&
      secondaryText !== (data.secondary_config_content ?? ""));

  async function copyCurrentPsk() {
    const current = data.ipsec_psk?.trim();
    if (!current) {
      toast.error(t("settingsProtocols.pskNotConfigured"));
      return;
    }
    try {
      await copyTextToClipboard(current);
      toast.success(t("settingsProtocols.pskCopied"));
    } catch {
      toast.error(t("settingsProtocols.pskCopyFailed"));
    }
  }

  const trimmedPsk = ipsecPsk.trim();
  const pskError = !trimmedPsk ? "settingsProtocols.pskRequired"
    : trimmedPsk.length < 4 ? "settingsProtocols.pskTooShort"
    : trimmedPsk.length > 128 ? "settingsProtocols.pskTooLong"
    : trimmedPsk.includes('"') || /[\n\r]/.test(trimmedPsk) ? "settingsProtocols.pskInvalidChars"
    : null;

  async function saveIpsecPsk() {
    setPskAttempted(true);
    if (pskError) return;
    if (trimmedPsk === (data.ipsec_psk ?? "").trim()) {
      toast.info(t("settingsProtocols.pskUnchanged"));
      return;
    }
    const trimmed = trimmedPsk;
    mutationGeneration.current += 1;
    const keyGeneration = ++pskGeneration.current;
    pskReadback.current = null;
    setSavingQuick(true);
    try {
      const result =
        scope.kind === "node"
          ? await nodesApi.updateProtocolQuick(
              scope.nodeId,
              data.protocol,
              {
                ipsec_psk: trimmed,
                restart: restartOnSave,
              },
              PROTOCOL_PSK_TIMEOUT_MS,
            )
          : await settingsApi.updateProtocolQuick(
              data.protocol,
              {
                ipsec_psk: trimmed,
                restart: restartOnSave,
              },
              PROTOCOL_PSK_TIMEOUT_MS,
            );
      const hosts = (result.failed_hosts ?? [])
        .map((host) => (host === "this panel" ? t("settingsProtocols.targetPanel") : host))
        .join(", ");
      const partial = hosts.length > 0;
      if (result.psk_rotation) {
        setRotation(result.psk_rotation);
        pskReadback.current = {
          id: result.psk_rotation.id, sequence: result.psk_rotation.sequence ?? 0,
          targetId: scope.kind === "node" ? scope.nodeId : result.psk_rotation.origin_node_id ?? null,
          generation: keyGeneration,
          started: result.settings.ipsec_psk === trimmed,
        };
        watchingRotation.current = result.psk_rotation.status === "applied"
          ? null : result.psk_rotation.id;
        if (result.psk_rotation.status === "applied") {
          toast.success(t("settingsProtocols.pskUpdated"));
        } else {
          toast.info(t("settingsProtocols.pskPending"));
        }
      } else if (partial) {
        toast.warning(t("settingsProtocols.pskPartial", { hosts }));
      } else {
        toast.success(t("settingsProtocols.pskUpdated"));
      }
      setPskAttempted(false);
      setIpsecPsk("");
      onPatched(data.protocol, result.settings);
      void rotationClient.invalidateQueries({ queryKey: ["settings", "l2tp-psk-rotation"] });
    } catch (e) {
      void rotationClient.invalidateQueries({ queryKey: ["settings", "l2tp-psk-rotation"] });
      toast.error(e instanceof ApiError ? e.message : t("settingsProtocols.pskUpdateFailed"));
    } finally {
      setSavingQuick(false);
    }
  }

  const configNamePreview =
    data.protocol === "openvpn"
      ? renderOpenVPNFilename(
          configName.trim() || t("settingsProtocols.configNamePlaceholderOpenVPN"),
          "ali",
          "Germany",
        )
      : data.protocol === "wireguard"
        ? renderWireGuardFilename(
            configName.trim() || t("settingsProtocols.configNamePlaceholderWireGuard"),
            "ali",
            "Germany",
            1,
            1,
          )
        : "";

  async function saveConfigName() {
    setSavingConfigName(true);
    try {
      const result = await settingsApi.updateProtocolQuick(
        data.protocol,
        { config_name: configName.trim(), restart: false },
        PROTOCOL_SETTINGS_TIMEOUT_MS,
      );
      onPatched(data.protocol, result.settings);
      toast.success(t("settingsProtocols.configNameSaved"));
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : t("settingsProtocols.configNameSaveFailed"));
    } finally {
      setSavingConfigName(false);
    }
  }

  async function saveQuick() {
    mutationGeneration.current += 1;
    setSavingQuick(true);
    try {
      const parsedPort = Number.parseInt(port, 10);
      const parsedTcp = Number.parseInt(portTcp, 10);
      const parsedUdp = Number.parseInt(portUdp, 10);
      const payload = {
        ...(data.can_edit_port && Number.isFinite(parsedPort) ? { port: parsedPort } : {}),
        ...(data.protocol === "openvpn" && transport === "both" && Number.isFinite(parsedTcp)
          ? { port_tcp: parsedTcp }
          : {}),
        ...(data.protocol === "anyconnect" && Number.isFinite(parsedUdp)
          ? { port_udp: parsedUdp }
          : {}),
        ...(data.can_edit_transport ? { transport } : {}),
        restart: restartOnSave,
      };
      const result =
        scope.kind === "node"
          ? await nodesApi.updateProtocolQuick(
              scope.nodeId,
              data.protocol,
              payload,
              PROTOCOL_SETTINGS_TIMEOUT_MS,
            )
          : await settingsApi.updateProtocolQuick(
              data.protocol,
              payload,
              PROTOCOL_SETTINGS_TIMEOUT_MS,
            );
      if (result.restarted || result.settings.service_status === "activating") {
        toast.info(t("settingsProtocols.restarting", { label: data.label }));
      } else toast.success(result.message || t("settingsProtocols.updated"));
      onPatched(data.protocol, result.settings);
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : t("settingsProtocols.updateFailed"));
    } finally {
      setSavingQuick(false);
    }
  }

  async function saveConfig() {
    mutationGeneration.current += 1;
    setSavingConfig(true);
    try {
      const payload = {
        content: configText,
        ...(data.secondary_config_path ? { secondary_content: secondaryText } : {}),
        restart: restartOnSave,
      };
      const result =
        scope.kind === "node"
          ? await nodesApi.saveProtocolConfig(scope.nodeId, data.protocol, payload)
          : await settingsApi.saveProtocolConfig(data.protocol, payload);
      setConfigOpen(false);
      onPatched(data.protocol, result.settings);
      if (restartOnSave && result.restarted) {
        toast.info(t("settingsProtocols.restarting", { label: data.label }), {
          duration: 2_000,
        });
      } else {
        toast.success(result.message || t("settingsProtocols.configSaved"));
      }
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : t("settingsProtocols.saveFailed"));
    } finally {
      setSavingConfig(false);
    }
  }

  async function restartService() {
    mutationGeneration.current += 1;
    setRestarting(true);
    try {
      const result =
        scope.kind === "node"
          ? await nodesApi.restartProtocol(scope.nodeId, data.protocol)
          : await systemApi.restartService(SERVICE_IDS[data.protocol], PROTOCOL_SETTINGS_TIMEOUT_MS);
      if (scope.kind === "panel" && "ok" in result && result.ok === false) {
        const tail = (result.log_tail ?? []).slice(-4).join("\n");
        toast.error(result.message || t("settingsProtocols.restartFailed"), {
          description: tail || undefined,
          duration: 12_000,
        });
        return;
      }
      const reported = "service_status" in result ? result.service_status : "";
      if (scope.kind === "node" && reported === "offline") {
        toast.warning(result.message || t("nodes.statusOffline"));
        onPatched(data.protocol, { ...data, service_status: "offline" });
        return;
      }
      toast.info(t("settingsProtocols.restarting", { label: data.label }));
      onPatched(data.protocol, { ...data, service_status: reported || "activating" });
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : t("settingsProtocols.restartFailed"));
    } finally {
      setRestarting(false);
    }
  }

  return (
    <Card className="enterprise-card overflow-hidden">
      <CardHeader className="pb-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <CardTitle className="flex items-center gap-2 text-base">
              <span className="rounded-md bg-muted px-2 py-0.5 text-xs font-semibold tracking-wide">
                {protocolBadge(data.protocol)}
              </span>
              {data.label}
            </CardTitle>
            <CardDescription className="font-mono text-xs">{data.config_path}</CardDescription>
          </div>
          <div className="flex items-center gap-2">
            <span className={`text-sm font-medium ${statusTone(data.service_status)}`}>
              {statusLabel(data.service_status, t)}
            </span>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={!data.installed || restarting || !canRestart}
              title={!canRestart ? t("settingsProtocols.restartNeedsNodesWrite") : t("settingsProtocols.restartTitle")}
              onClick={() => void restartService()}
            >
              {restarting ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <RefreshCw className="h-4 w-4" />
              )}
              <span className="sr-only">Restart</span>
            </Button>
          </div>
        </div>
      </CardHeader>

      <CardContent className="space-y-4 border-t border-border/60 pt-4">
        {!data.installed ? (
          <p className="text-sm text-muted-foreground">
            {t("settingsProtocols.notInstalled")}
          </p>
        ) : (
          <>
            {data.ports_readonly.length > 0 && (
              <div className="rounded-md border border-border/60 bg-muted/30 px-3 py-2 text-sm text-muted-foreground">
                <span className="font-medium text-foreground">{t("settingsProtocols.fixedPorts")} </span>
                {data.ports_readonly.join(" · ")}
                <span className="mt-1 block text-xs">
                  {t("settingsProtocols.l2tpPortsHint")}
                </span>
              </div>
            )}

            {data.protocol === "l2tp" && rotation && (
              <div role="status" className="space-y-1 text-sm text-muted-foreground">
                <p>{t(rotation.status === "applied"
                  ? "settingsProtocols.pskPropagationComplete"
                  : rotation.status === "superseded"
                    ? "settingsProtocols.pskSuperseded"
                    : "settingsProtocols.pskPropagationPending", {
                  applied: rotation.applied, total: rotation.total,
                  pending: rotation.pending, failed: rotation.failed,
                })}</p>
                {rotation.hosts.filter((host) => host.error && host.status === "pending").map((host) => (
                  <p key={host.node_id}>{host.name}: {t("settingsProtocols.pskHostRetryPending")}</p>
                ))}
                {rotationUnavailable && <p>{t("settingsProtocols.pskProgressUnavailable")}</p>}
              </div>
            )}
            {data.can_edit_ipsec_psk && (
              <div className="space-y-3 rounded-md border border-border/60 bg-muted/30 px-3 py-3">
                <div className="space-y-1">
                  <p className="text-sm font-medium text-foreground">
                    {t("settingsProtocols.pskTitle")}
                  </p>
                  {scope.kind === "node" ? null : (
                    <p className="text-xs text-muted-foreground">{t("settingsProtocols.pskHint")}</p>
                  )}
                </div>
                <div className="space-y-2">
                  <Label htmlFor={`${data.protocol}-ipsec-psk-current`}>
                    {t("settingsProtocols.pskCurrent")}
                  </Label>
                  <div className="flex gap-2">
                    <Input
                      id={`${data.protocol}-ipsec-psk-current`}
                      readOnly
                      type={showCurrentPsk ? "text" : "password"}
                      value={data.ipsec_psk ?? ""}
                      placeholder={
                        data.ipsec_psk_configured
                          ? "—"
                          : t("settingsProtocols.pskNotConfigured")
                      }
                      className="font-mono"
                      autoComplete="off"
                      spellCheck={false}
                    />
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={!data.ipsec_psk}
                      onClick={() => setShowCurrentPsk((v) => !v)}
                    >
                      {showCurrentPsk ? (
                        <EyeOff className="h-4 w-4" />
                      ) : (
                        <Eye className="h-4 w-4" />
                      )}
                      <span className="sr-only">
                        {showCurrentPsk
                          ? t("settingsProtocols.pskHide")
                          : t("settingsProtocols.pskShow")}
                      </span>
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={!data.ipsec_psk}
                      onClick={() => void copyCurrentPsk()}
                    >
                      <Copy className="h-4 w-4" />
                      <span className="sr-only">{t("settingsProtocols.pskCopy")}</span>
                    </Button>
                  </div>
                </div>
                <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
                  <div className="grow space-y-2">
                    <Label htmlFor={`${data.protocol}-ipsec-psk`}>
                      {t("settingsProtocols.pskNew")}
                    </Label>
                    <div className="flex gap-2">
                      <Input
                        id={`${data.protocol}-ipsec-psk`}
                        aria-invalid={pskAttempted && !!pskError}
                        aria-describedby={pskAttempted && pskError ? `${data.protocol}-ipsec-psk-error` : undefined}
                        type={showNewPsk ? "text" : "password"}
                        autoComplete="new-password"
                        maxLength={128}
                        value={ipsecPsk}
                        onChange={(e) => setIpsecPsk(e.target.value)}
                        placeholder={t("settingsProtocols.pskNewPlaceholder")}
                        disabled={!canEditConfig}
                        className="font-mono"
                        spellCheck={false}
                      />
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={!ipsecPsk}
                        onClick={() => setShowNewPsk((v) => !v)}
                      >
                        {showNewPsk ? (
                          <EyeOff className="h-4 w-4" />
                        ) : (
                          <Eye className="h-4 w-4" />
                        )}
                        <span className="sr-only">
                          {showNewPsk
                            ? t("settingsProtocols.pskHide")
                            : t("settingsProtocols.pskShow")}
                        </span>
                      </Button>
                    </div>
                    {pskAttempted && pskError ? <p id={`${data.protocol}-ipsec-psk-error`} role="alert" className="text-xs text-destructive">{t(pskError)}</p> : null}
                  </div>
                  <Button
                    type="button"
                    size="sm"
                    disabled={saveLocked}
                    onClick={() => void saveIpsecPsk()}
                  >
                    {savingQuick ? (
                      <Loader2 className="h-4 w-4 animate-spin" />
                    ) : (
                      <Save className="h-4 w-4" />
                    )}
                    {t("settingsProtocols.pskApply")}
                  </Button>
                </div>
              </div>
            )}

            {(data.can_edit_port || data.can_edit_transport) && (
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {data.can_edit_port && (
                  <div className="space-y-2">
                    <Label htmlFor={`${data.protocol}-port`}>
                      {data.protocol === "anyconnect"
                        ? t("settingsProtocols.tcpPort")
                        : data.protocol === "openvpn" && transport === "both"
                          ? t("settingsProtocols.udpPort")
                          : t("settingsProtocols.port")}
                    </Label>
                    <Input
                      id={`${data.protocol}-port`}
                      type="number"
                      min={1}
                      max={65535}
                      value={port}
                      onChange={(e) => setPort(e.target.value)}
                      disabled={!canEditConfig}
                    />
                  </div>
                )}
                {data.protocol === "openvpn" && transport === "both" && data.can_edit_port && (
                  <div className="space-y-2">
                    <Label htmlFor={`${data.protocol}-port-tcp`}>
                      {t("settingsProtocols.tcpPort")}
                    </Label>
                    <Input
                      id={`${data.protocol}-port-tcp`}
                      type="number"
                      min={1}
                      max={65535}
                      value={portTcp}
                      onChange={(e) => setPortTcp(e.target.value)}
                      disabled={!canEditConfig}
                    />
                  </div>
                )}
                {data.protocol === "anyconnect" && data.can_edit_port && (
                  <div className="space-y-2">
                    <Label htmlFor={`${data.protocol}-port-udp`}>
                      {t("settingsProtocols.udpPort")}
                    </Label>
                    <Input
                      id={`${data.protocol}-port-udp`}
                      type="number"
                      min={1}
                      max={65535}
                      value={portUdp}
                      onChange={(e) => setPortUdp(e.target.value)}
                      disabled={!canEditConfig}
                    />
                  </div>
                )}
                {data.can_edit_transport && (
                  <div className="space-y-2">
                    <Label htmlFor={`${data.protocol}-transport`}>
                      {t("settingsProtocols.transport")}
                    </Label>
                    <DialogSelect
                      id={`${data.protocol}-transport`}
                      value={transport}
                      onValueChange={(v) => setTransport(v as "udp" | "tcp" | "both")}
                      options={[
                        { value: "udp", label: "UDP" },
                        { value: "tcp", label: "TCP" },
                        { value: "both", label: t("settingsProtocols.transportBoth") },
                      ]}
                      disabled={!canEditConfig}
                    />
                  </div>
                )}
              </div>
            )}

            {(data.can_edit_port || data.can_edit_transport) && (
              <div className="flex flex-wrap items-center gap-3">
                <label className="flex items-center gap-2 text-sm text-muted-foreground">
                  <Checkbox
                    checked={restartOnSave}
                    onCheckedChange={(v) => setRestartOnSave(v === true)}
                  />
                  {t("settingsProtocols.restartAfterSave")}
                </label>
                <p className="text-xs text-warning">
                  {t("settingsProtocols.restartDisconnects")}
                </p>
                <Button
                  type="button"
                  size="sm"
                  disabled={saveLocked}
                  onClick={() => void saveQuick()}
                >
                  {savingQuick ? (
                    <Loader2 className="h-4 w-4 animate-spin" />
                  ) : (
                    <Save className="h-4 w-4" />
                  )}
                  {t("settingsProtocols.applyPort")}
                </Button>
              </div>
            )}

            {scope.kind === "panel" &&
              data.can_edit_config_name &&
              (data.protocol === "openvpn" || data.protocol === "wireguard") && (
                <div className="space-y-2.5 rounded-md border border-border/60 bg-muted/30 px-3 py-3">
                  <div className="space-y-1">
                    <Label htmlFor={`${data.protocol}-config-name`}>
                      {t("settingsProtocols.configNameTitle")}
                    </Label>
                    <p className="text-xs text-muted-foreground">
                      {t("settingsProtocols.configNameHint")}
                    </p>
                  </div>
                  <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center">
                    <Input
                      id={`${data.protocol}-config-name`}
                      type="text"
                      dir="ltr"
                      maxLength={64}
                      value={configName}
                      onChange={(e) => setConfigName(e.target.value)}
                      placeholder={
                        data.protocol === "openvpn"
                          ? t("settingsProtocols.configNamePlaceholderOpenVPN")
                          : t("settingsProtocols.configNamePlaceholderWireGuard")
                      }
                      disabled={!canEditConfig}
                      className="font-mono"
                      spellCheck={false}
                    />
                    <Button
                      type="button"
                      size="sm"
                      disabled={saveLocked}
                      onClick={() => void saveConfigName()}
                      className="shrink-0"
                    >
                      {savingConfigName ? (
                        <Loader2 className="h-4 w-4 animate-spin" />
                      ) : (
                        <Save className="h-4 w-4" />
                      )}
                      {t("settingsProtocols.configNameSave")}
                    </Button>
                  </div>
                  <p className="font-mono text-xs text-muted-foreground" dir="ltr">
                    {t("settingsProtocols.configNamePreview", { filename: configNamePreview })}
                  </p>
                </div>
              )}

            <div className="space-y-2">
              <Button
                type="button"
                variant="outline"
                className="w-full justify-between"
                onClick={() => setConfigOpen((open) => !open)}
              >
                <span className="flex items-center gap-2">
                  <FileCode2 className="h-4 w-4" />
                  {configOpen ? t("settingsProtocols.hideConfig") : t("settingsProtocols.showConfig")}
                </span>
                {configOpen ? (
                  <ChevronUp className="h-4 w-4 opacity-60" />
                ) : (
                  <ChevronDown className="h-4 w-4 opacity-60" />
                )}
              </Button>
              {configOpen ? (
                <div className="space-y-3 rounded-lg border border-border/60 bg-muted/20 p-3">
                  {data.protocol === "openvpn" && data.secondary_config_path ? (
                    <div className="space-y-3">
                      <div className="flex flex-wrap gap-2">
                        <Button
                          type="button"
                          size="sm"
                          variant={configTab === "primary" ? "default" : "outline"}
                          onClick={() => setConfigTab("primary")}
                        >
                          {t("settingsProtocols.openvpnUdpConfigTab")}
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          variant={configTab === "secondary" ? "default" : "outline"}
                          onClick={() => setConfigTab("secondary")}
                        >
                          {t("settingsProtocols.openvpnTcpConfigTab")}
                        </Button>
                      </div>
                      {configTab === "primary" ? (
                        <div className="space-y-2">
                          <Label className="font-mono text-xs">{data.config_path}</Label>
                          <Textarea
                            value={configText}
                            onChange={(e) => setConfigText(e.target.value)}
                            rows={Math.min(40, Math.max(16, configText.split("\n").length))}
                            className="max-h-[70vh] min-h-[320px] overflow-y-auto font-mono text-xs leading-relaxed"
                            spellCheck={false}
                            disabled={!canEditConfig}
                          />
                        </div>
                      ) : (
                        <div className="space-y-2">
                          <Label className="font-mono text-xs">{data.secondary_config_path}</Label>
                          <Textarea
                            value={secondaryText}
                            onChange={(e) => setSecondaryText(e.target.value)}
                            rows={Math.min(40, Math.max(16, secondaryText.split("\n").length))}
                            className="max-h-[70vh] min-h-[320px] overflow-y-auto font-mono text-xs leading-relaxed"
                            spellCheck={false}
                            disabled={!canEditConfig}
                          />
                        </div>
                      )}
                    </div>
                  ) : (
                    <>
                      <div className="space-y-2">
                        <Label className="font-mono text-xs">{data.config_path}</Label>
                        <Textarea
                          value={configText}
                          onChange={(e) => setConfigText(e.target.value)}
                          rows={Math.min(40, Math.max(16, configText.split("\n").length))}
                          className="max-h-[70vh] min-h-[320px] overflow-y-auto font-mono text-xs leading-relaxed"
                          spellCheck={false}
                          disabled={!canEditConfig}
                        />
                      </div>
                      {data.secondary_config_path && (
                        <div className="space-y-2">
                          <Label className="font-mono text-xs">{data.secondary_config_path}</Label>
                          <Textarea
                            value={secondaryText}
                            onChange={(e) => setSecondaryText(e.target.value)}
                            rows={Math.min(32, Math.max(12, secondaryText.split("\n").length))}
                            className="max-h-[60vh] min-h-[220px] overflow-y-auto font-mono text-xs leading-relaxed"
                            spellCheck={false}
                            disabled={!canEditConfig}
                          />
                        </div>
                      )}
                    </>
                  )}
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="text-xs text-muted-foreground">
                      {t("settingsProtocols.configBackupHint")}
                    </p>
                    <Button
                      type="button"
                      size="sm"
                      disabled={!dirtyConfig || !canEditConfig || savingConfig}
                      onClick={() => void saveConfig()}
                    >
                      {savingConfig ? (
                        <Loader2 className="h-4 w-4 animate-spin" />
                      ) : (
                        <Save className="h-4 w-4" />
                      )}
                      {t("settingsProtocols.saveConfig")}
                    </Button>
                  </div>
                </div>
              ) : null}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}

export function SettingsProtocolsPanel({
  nodeId = null,
  showTargetSelect = false,
  compact = false,
}: {
  nodeId?: number | null;
  showTargetSelect?: boolean;
  compact?: boolean;
}) {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const permissions = useAdminSession()?.permissions;
  const canPickNodes = showTargetSelect && canReadNodes(permissions);
  const [target, setTarget] = useState(nodeId != null ? String(nodeId) : "panel");

  useEffect(() => {
    if (nodeId != null) setTarget(String(nodeId));
  }, [nodeId]);

  const scope: ProtocolScope =
    nodeId != null
      ? { kind: "node", nodeId }
      : target === "panel"
        ? { kind: "panel" }
        : { kind: "node", nodeId: Number.parseInt(target, 10) };

  const nodesQuery = useQuery({
    queryKey: ["nodes"],
    queryFn: () => nodesApi.list(),
    enabled: canPickNodes,
    staleTime: 30_000,
  });

  const query = useQuery({
    queryKey: protocolsQueryKey(scope),
    queryFn: () =>
      scope.kind === "node" ? nodesApi.protocolSettingsList(scope.nodeId) : settingsApi.protocols(),
    staleTime: 15_000,
    refetchOnMount: true,
    refetchOnWindowFocus: true,
    enabled: scope.kind === "panel" || Number.isFinite(scope.nodeId),
    refetchInterval: false,
  });
  const protocols = useMemo(
    () =>
      [...(query.data?.protocols ?? [])].sort(
        (a, b) => PROTOCOL_ORDER.indexOf(a.protocol) - PROTOCOL_ORDER.indexOf(b.protocol),
      ),
    [query.data],
  );
  const hasData = protocols.length > 0;
  const rotationQuery = useQuery({
    queryKey: ["settings", "l2tp-psk-rotation", "current"],
    queryFn: () => settingsApi.pskRotation("current"),
    enabled: canSaveRawProtocolConfig(permissions) && protocols.some((item) => item.protocol === "l2tp"),
    refetchInterval: (q) => (q.state.data?.pending ?? 0) > 0 ? 2_000 : false,
  });

  const handlePatched = (protocol: ProtocolId, settings: ProtocolSettingsRead, options?: { pskOnly?: boolean }) => {
    if (options?.pskOnly) {
      queryClient.setQueryData<ProtocolListResponse>(protocolsQueryKey(scope), (old) => {
        if (!old) return old;
        return { protocols: old.protocols.map((item) => item.protocol === protocol ? {
          ...item, ipsec_psk: settings.ipsec_psk, ipsec_psk_configured: settings.ipsec_psk_configured,
        } : item) };
      });
    } else patchProtocolsCache(queryClient, protocol, settings, scope);
    if (scope.kind === "node") {
      void queryClient.invalidateQueries({ queryKey: ["nodes"] });
    }
  };

  const handleStatus = (protocol: ProtocolId, status: ProtocolSettingsRead) => {
    queryClient.setQueryData<ProtocolListResponse>(protocolsQueryKey(scope), (old) => {
      if (!old) return old;
      return { protocols: old.protocols.map((item) => item.protocol === protocol
        ? mergeProtocolStatus(item, status) : item) };
    });
  };

  const targetOptions = useMemo(() => {
    const items: { value: string; label: string }[] = [
      { value: "panel", label: t("settingsProtocols.targetPanel") },
    ];
    for (const node of nodesQuery.data ?? []) {
      items.push({ value: String(node.id), label: nodeDisplayName(node) });
    }
    return items;
  }, [nodesQuery.data, t]);

  const description = scope.kind === "node" ? "" : t("settingsProtocols.description");

  return (
    <div className="space-y-4">
      {compact ? null : (
        <Card className="enterprise-card">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Shield className="h-5 w-5 shrink-0" />
              {t("settingsProtocols.title")}
            </CardTitle>
            {description ? <CardDescription>{description}</CardDescription> : null}
          </CardHeader>
          {canPickNodes ? (
            <CardContent className="pt-0">
              <div className="max-w-sm space-y-2">
                <Label>{t("settingsProtocols.target")}</Label>
                <DialogSelect
                  value={target}
                  onValueChange={setTarget}
                  options={targetOptions}
                  aria-label={t("settingsProtocols.target")}
                />
                {scope.kind === "node" ? (
                  <p className="text-xs text-muted-foreground">{t("settingsProtocols.nodeHint")}</p>
                ) : null}
              </div>
            </CardContent>
          ) : null}
        </Card>
      )}

      {query.isLoading && !hasData ? (
        <div className="flex items-center justify-center gap-2 py-12 text-muted-foreground">
          <Loader2 className="h-5 w-5 animate-spin" />
          {t("settingsProtocols.loading")}
        </div>
      ) : query.isError && !hasData ? (
        <ErrorState
          message={query.error instanceof Error ? query.error.message : t("settingsProtocols.loadFailed")}
          onRetry={() => void query.refetch()}
        />
      ) : (
        <div className="grid gap-4">
          {protocols.map((item) => (
            <ProtocolCard
              key={`${scope.kind}-${scope.kind === "node" ? scope.nodeId : "panel"}-${item.protocol}`}
              data={item}
              scope={scope}
              onPatched={handlePatched}
              onStatus={handleStatus}
              rotationProgress={rotationQuery.data}
              rotationUnavailable={rotationQuery.isError}
            />
          ))}
        </div>
      )}
    </div>
  );
}
