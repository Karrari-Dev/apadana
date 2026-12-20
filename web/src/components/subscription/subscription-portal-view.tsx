"use client";

import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { useTheme } from "next-themes";
import { useQuery } from "@tanstack/react-query";
import { ChevronDown, Download, Loader2, Wifi, WifiOff, ArrowDown, ArrowUp } from "lucide-react";
import { toast } from "sonner";
import { CopyButton } from "@/components/enterprise/copy-button";
import { SubscriptionLocaleToggle } from "@/components/subscription/subscription-locale-toggle";
import { SubscriptionThemeToggle } from "@/components/subscription/subscription-theme-toggle";
import { ProtocolAppDownload } from "@/components/subscription/subscription-apps-card";
import {
  applyBrandFavicon,
  captureFavicons,
  clearSubscriptionTheme,
  paintSubscriptionTheme,
  subLogoUrl,
} from "@/components/subscription/subscription-theme-apply";
import { StatusDot } from "@/components/enterprise/status-dot";
import { UsageBar } from "@/components/enterprise/usage-bar";
import { ProtocolBadge, protocolCardClass } from "@/components/users/protocol-badge";
import { WireGuardQr } from "@/components/users/wireguard-qr";
import { useI18n } from "@/components/providers/i18n-provider";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { DropdownSelect } from "@/components/ui/dropdown-select";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { ApiError } from "@/lib/api/client";
import { subscriptionPublicApi } from "@/lib/api/endpoints";
import { telegramHref } from "@/lib/subscription-apps";
import { downloadQrPng, downloadText } from "@/lib/download";
import {
  formatConnectedSince,
  formatExpirySummary,
  formatLastOnline,
  formatTrafficBreakdown,
} from "@/lib/subscription-format";
import { protocolLabel } from "@/lib/protocol-labels";
import { SUBSCRIPTION_PORTAL_POLL_MS, SUBSCRIPTION_PORTAL_STALE_MS } from "@/lib/realtime-config";
import { cn } from "@/lib/utils";
import { panelLatinFont } from "@/lib/panel-typography";
import shellStyles from "@/components/layout/panel-shell.module.css";
import styles from "./subscription-portal.module.css";
import type {
  AnyConnectConfigExport,
  L2tpConfigExport,
  OpenVpnConfigExport,
  SubscriptionPortalProtocol,
  SubscriptionPortalRead,
  WireGuardConfigExport,
} from "@/types/api";

type WireGuardProfile = {
  filename: string;
  content: string;
  qr_payload: string;
};

type ProtocolKey = SubscriptionPortalProtocol["protocol"];

function statusVariant(status: SubscriptionPortalRead["status"]) {
  if (status === "active") return "success" as const;
  if (status === "pending") return "secondary" as const;
  return "destructive" as const;
}

function resolveFilename(base: string, ext: string) {
  return base.endsWith(ext) ? base : `${base}${ext}`;
}

function wireGuardProfiles(data: WireGuardConfigExport): WireGuardProfile[] {
  if (data.profiles && data.profiles.length > 1) return data.profiles;
  return [{ filename: data.filename, content: data.content, qr_payload: data.qr_payload }];
}

async function downloadProtocol(
  token: string,
  protocol: ProtocolKey,
  nodeId: number | null | undefined,
  username: string,
  isCurrent: () => boolean,
) {
  const node = nodeId ?? undefined;
  if (protocol === "openvpn") {
    const data = await subscriptionPublicApi.exportOpenVpn(token, node);
    if (!isCurrent()) return false;
    downloadText(resolveFilename(data.filename || username, ".ovpn"), data.content);
    return true;
  }
  if (protocol === "wireguard") {
    const data = await subscriptionPublicApi.exportWireGuard(token, node);
    if (!isCurrent()) return false;
    const filename = resolveFilename(data.filename || username, ".conf");
    downloadText(filename, data.content);
    return true;
  }
  return false;
}

function CredentialRow({ label, value }: { label: string; value: string | null | undefined }) {
  const { t } = useI18n();
  if (!value) return null;
  return (
    <div className={styles.credential} data-panel-readonly-field>
      <div className="min-w-0 flex-1">
        <p className="text-xs font-medium text-muted-foreground">{label}</p>
        <p
          dir="ltr"
          className={cn("mt-0.5 break-all font-mono text-sm", label === t("subscription.username") && "user-name")}
        >
          {value}
        </p>
      </div>
      <CopyButton
        value={value}
        label={t("subscription.copiedNamed", { label })}
        variant="outline"
        size="icon"
        className="h-11 w-11"
      />
    </div>
  );
}

function WireGuardFileBody({
  file,
  username,
  downloading,
  onProfile,
}: {
  file: WireGuardProfile;
  username: string;
  downloading: boolean;
  onProfile: (file: WireGuardProfile, kind: "file" | "qr") => void;
}) {
  const { t } = useI18n();
  return (
    <div className="min-w-0 space-y-3">
      {file.qr_payload ? (
        <button
          type="button"
          onClick={() => void onProfile(file, "qr")}
          disabled={downloading}
          className={styles.qrCard}
        >
          <WireGuardQr payload={file.qr_payload} size={180} className="max-w-full" />
          <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
            {downloading ? <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin" /> : null}
            {t("subscription.tapToDownloadQr")}
          </span>
        </button>
      ) : null}
      <Button className="w-full min-w-0" disabled={downloading} onClick={() => void onProfile(file, "file")}>
        {downloading ? <Loader2 className="h-4 w-4 shrink-0 animate-spin" /> : <Download className="h-4 w-4 shrink-0" />}
        <span className="min-w-0 truncate">
          {t("subscription.downloadNamed", { filename: resolveFilename(file.filename || username, ".conf") })}
        </span>
      </Button>
    </div>
  );
}

function WireGuardFiles({
  files,
  username,
  downloading,
  openFile,
  setOpenFile,
  onProfile,
}: {
  files: WireGuardProfile[];
  username: string;
  downloading: boolean;
  openFile: string | null;
  setOpenFile: (filename: string | null) => void;
  onProfile: (file: WireGuardProfile, kind: "file" | "qr") => void;
}) {
  if (files.length <= 1) {
    const file = files[0];
    if (!file) return null;
    return (
      <div className="min-w-0" data-wireguard-profile={file.filename}>
        <WireGuardFileBody file={file} username={username} downloading={downloading} onProfile={onProfile} />
      </div>
    );
  }
  return (
    <div className="min-w-0 space-y-2">
      {files.map((file) => {
        const name = file.filename || file.qr_payload;
        const fileOpen = openFile === name;
        return (
          <div key={name} className="min-w-0 space-y-3" data-wireguard-profile={file.filename}>
            <button
              type="button"
              className={styles.fileToggle}
              data-wireguard-file={file.filename}
              aria-expanded={fileOpen}
              onClick={() => setOpenFile(fileOpen ? null : name)}
            >
              <span className="break-all text-sm font-medium" dir="ltr">{file.filename}</span>
              <ChevronDown className={cn(styles.mark, "h-4 w-4 shrink-0 transition-transform", fileOpen && "rotate-180")} />
            </button>
            {fileOpen ? (
              <WireGuardFileBody file={file} username={username} downloading={downloading} onProfile={onProfile} />
            ) : null}
          </div>
        );
      })}
    </div>
  );
}

function SessionCountMark({ count }: { count: number }) {
  if (count <= 1) return null;
  return (
    <span className="min-w-4 rounded-full bg-primary/15 px-1 text-center text-[10px] font-semibold tabular-nums leading-4 text-foreground">
      {count}
    </span>
  );
}

function ConnectedProtocolBadge({ protocol, onActivate }: { protocol: SubscriptionPortalProtocol; onActivate: () => void }) {
  const { t, locale } = useI18n();
  const name = protocolLabel(protocol.protocol);
  const connectedAt = formatConnectedSince(
    protocol.connected_since,
    protocol.connected_since_label,
    locale,
    t,
  );

  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <button
          type="button"
          onClick={onActivate}
          data-subscription-connected-protocol={protocol.protocol}
          className="inline-flex items-center gap-1 rounded-full focus:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-card"
          aria-label={
            protocol.active_sessions > 1
              ? `${name} · ${t("subscription.activeSessions", { count: protocol.active_sessions })} · ${t("subscription.connectedSince")} ${connectedAt}`
              : `${name} ${t("subscription.connectedSince")} ${connectedAt}`
          }
        >
          <ProtocolBadge protocol={protocol.protocol} className="cursor-help text-[11px]" />
          <SessionCountMark count={protocol.active_sessions} />
        </button>
      </TooltipTrigger>
      <TooltipContent side="top" className="max-w-[240px] text-center">
        <p className="font-medium">{name}</p>
        <p className="mt-0.5 text-muted-foreground">{t("subscription.connectedSince")}</p>
        <p className="mt-0.5 font-medium">{connectedAt}</p>
        {protocol.active_sessions > 1 ? (
          <p className="mt-1 text-muted-foreground">
            {t("subscription.activeSessions", { count: protocol.active_sessions })}
          </p>
        ) : null}
      </TooltipContent>
    </Tooltip>
  );
}

function ProtocolCard({
  protocol,
  portal,
  token,
  selectedNodeId,
  open,
  setOpen,
}: {
  protocol: SubscriptionPortalProtocol;
  portal: SubscriptionPortalRead;
  token: string;
  selectedNodeId: number | null;
  open: boolean;
  setOpen: (open: boolean) => void;
}) {
  const { t, locale } = useI18n();
  const expandable =
    protocol.enabled &&
    (protocol.protocol === "openvpn" ||
      protocol.protocol === "wireguard" ||
      protocol.protocol === "anyconnect" ||
      protocol.protocol === "l2tp");
  const [downloading, setDownloading] = useState(false);
  const [loading, setLoading] = useState(false);
  const [openFile, setOpenFile] = useState<string | null>(null);
  const [wg, setWg] = useState<WireGuardConfigExport | null>(null);
  const [ovpn, setOvpn] = useState<OpenVpnConfigExport | null>(null);
  const [ovpnTcp, setOvpnTcp] = useState<OpenVpnConfigExport | null>(null);
  const [ac, setAc] = useState<AnyConnectConfigExport | null>(null);
  const [l2tp, setL2tp] = useState<L2tpConfigExport | null>(null);
  const loadingRef = useRef(false);

  const currentRef = useRef(true);
  useLayoutEffect(() => {
    currentRef.current = true;
    return () => { currentRef.current = false; };
  }, []);

  const loadDetails = useCallback(async () => {
    if (loadingRef.current || !portal.downloads_allowed) return;
    setWg(null);
    setOvpn(null);
    setOvpnTcp(null);
    setAc(null);
    setL2tp(null);
    loadingRef.current = true;
    setLoading(true);
    try {
      const node = selectedNodeId ?? undefined;
      if (protocol.protocol === "wireguard") {
        const data = await subscriptionPublicApi.exportWireGuard(token, node);
        if (currentRef.current) setWg(data);
      } else if (protocol.protocol === "openvpn") {
        const data = await subscriptionPublicApi.exportOpenVpn(token, node);
        if (currentRef.current) setOvpn(data);
        if (data.filename.toLowerCase().endsWith("-udp.ovpn")) {
          try {
            const tcpData = await subscriptionPublicApi.exportOpenVpn(token, node, "tcp");
            if (currentRef.current) setOvpnTcp(tcpData);
          } catch {
            if (currentRef.current) setOvpnTcp(null);
          }
        }
      } else if (protocol.protocol === "anyconnect") {
        const data = await subscriptionPublicApi.exportAnyConnect(token, node);
        if (currentRef.current) setAc(data);
      } else if (protocol.protocol === "l2tp") {
        const data = await subscriptionPublicApi.exportL2tp(token, node);
        if (currentRef.current) setL2tp(data);
      }
    } catch (err) {
      if (currentRef.current) {
        toast.error(err instanceof ApiError ? err.message : t("subscription.toasts.loadConfigError"));
        setOpen(false);
      }
    } finally {
      if (currentRef.current) {
        loadingRef.current = false;
        setLoading(false);
      }
    }
  }, [portal.downloads_allowed, selectedNodeId, protocol.protocol, token, t, setOpen]);

  const loadDetailsRef = useRef(loadDetails);
  loadDetailsRef.current = loadDetails;
  useEffect(() => {
    if (open && expandable) void loadDetailsRef.current();
    if (!open) setOpenFile(null);
  }, [open, expandable]);

  async function toggleOpen() {
    if (!expandable) return;
    const next = !open;
    setOpen(next);
  }

  async function onDownload() {
    if (!protocol.downloadable) return;
    setDownloading(true);
    try {
      const saved = await downloadProtocol(
        token, protocol.protocol, selectedNodeId, portal.username, () => currentRef.current,
      );
      if (saved && currentRef.current) toast.success(t("subscription.toasts.downloaded"));
    } catch (err) {
      if (currentRef.current) {
        toast.error(err instanceof ApiError ? err.message : t("subscription.toasts.downloadError"));
      }
    } finally {
      if (currentRef.current) setDownloading(false);
    }
  }

  async function onProfile(file: WireGuardProfile, kind: "file" | "qr") {
    setDownloading(true);
    try {
      const data = await subscriptionPublicApi.exportWireGuard(token, selectedNodeId ?? undefined);
      if (!currentRef.current) return;
      setWg(data);
      const files = wireGuardProfiles(data);
      const match = files.find((item) => item.filename === file.filename) ?? files[0];
      if (!match) return;
      if (kind === "qr") {
        if (!match.qr_payload) return;
        const base = (match.filename || portal.username).replace(/\.[^.]+$/, "") || portal.username;
        await downloadQrPng(`${base}-qr`, match.qr_payload);
        if (currentRef.current) toast.success(t("subscription.toasts.qrDownloaded"));
        return;
      }
      downloadText(resolveFilename(match.filename || portal.username, ".conf"), match.content);
      if (currentRef.current) toast.success(t("subscription.toasts.downloaded"));
    } catch (err) {
      if (currentRef.current) {
        toast.error(err instanceof ApiError ? err.message : t(kind === "qr" ? "subscription.toasts.qrDownloadError" : "subscription.toasts.downloadError"));
      }
    } finally {
      if (currentRef.current) setDownloading(false);
    }
  }

  const lastOnline = formatLastOnline(protocol.last_seen_at, locale, t, protocol.online);

  return (
    <Card
      className={cn(
        "min-w-0 overflow-hidden transition-colors",
        styles.protocolCard,
        protocolCardClass(protocol.protocol),
      )}
    >
      <div className="flex min-w-0 items-start gap-3 p-4">
        <button
          type="button"
          className={cn(
            "flex min-w-0 flex-1 items-start gap-3 text-start",
            expandable && "cursor-pointer",
          )}
          onClick={() => void toggleOpen()}
          disabled={!expandable}
          aria-expanded={expandable ? open : undefined}
          data-subscription-protocol-toggle={protocol.protocol}
        >
          <StatusDot
            variant={protocol.online ? "success" : "muted"}
            pulse={protocol.online}
            className="mt-1 shrink-0"
          />
          <div className="min-w-0 flex-1">
            <div className="flex min-w-0 flex-wrap items-center gap-2">
              <span className="min-w-0 break-words text-base font-medium">
                {protocolLabel(protocol.protocol)}
              </span>
              <ProtocolBadge protocol={protocol.protocol} className="max-w-full shrink-0 text-[11px] px-2 py-0.5" />
              {protocol.online ? <SessionCountMark count={protocol.active_sessions} /> : null}
            </div>
            <p className="mt-0.5 break-words text-sm text-muted-foreground">
              {t("subscription.lastOnlineInline", { value: lastOnline })}
            </p>
          </div>
          {expandable ? (
            <ChevronDown
              className={cn(styles.mark, "mt-0.5 h-5 w-5 shrink-0 transition-transform", open && "rotate-180")}
            />
          ) : null}
        </button>
      </div>

      {open && expandable ? (
        <div className={styles.protocolBody}>
          {loading ? (
            <p className="py-4 text-center text-sm text-muted-foreground">{t("common.loading")}</p>
          ) : null}

          {wg && protocol.protocol === "wireguard" ? (
            <WireGuardFiles
              files={wireGuardProfiles(wg)}
              username={portal.username}
              downloading={downloading}
              openFile={openFile}
              setOpenFile={setOpenFile}
              onProfile={onProfile}
            />
          ) : null}

          {ovpn && protocol.protocol === "openvpn" ? (
            <div className="min-w-0 space-y-2.5">
              <CredentialRow label={t("subscription.username")} value={ovpn.username} />
              <CredentialRow label={t("subscription.password")} value={ovpn.password} />
              <Button className="w-full min-w-0" disabled={downloading} onClick={() => void onDownload()}>
                {downloading ? <Loader2 className="h-4 w-4 shrink-0 animate-spin" /> : <Download className="h-4 w-4 shrink-0" />}
                <span className="min-w-0 truncate">
                  {t("subscription.downloadNamed", { filename: resolveFilename(ovpn.filename, ".ovpn") })}
                </span>
              </Button>
              {ovpnTcp ? (
                <Button
                  variant="outline"
                  className="w-full min-w-0"
                  disabled={downloading}
                  onClick={() => {
                    downloadText(resolveFilename(ovpnTcp.filename || portal.username, ".ovpn"), ovpnTcp.content);
                    toast.success(t("subscription.toasts.downloaded"));
                  }}
                >
                  <Download className="h-4 w-4 shrink-0" />
                  <span className="min-w-0 truncate">
                    {t("subscription.downloadNamed", { filename: resolveFilename(ovpnTcp.filename, ".ovpn") })}
                  </span>
                </Button>
              ) : null}
            </div>
          ) : null}

          {ac && protocol.protocol === "anyconnect" ? (
            <div className="min-w-0 space-y-2.5">
              <CredentialRow label={t("subscription.server")} value={ac.server} />
              <CredentialRow label={t("subscription.username")} value={ac.username} />
              <CredentialRow label={t("subscription.password")} value={ac.password} />
            </div>
          ) : null}

          {l2tp && protocol.protocol === "l2tp" ? (
            <div className="min-w-0 space-y-2.5">
              <CredentialRow label={t("subscription.server")} value={l2tp.server} />
              <CredentialRow label={t("subscription.psk")} value={l2tp.ipsec_psk} />
              <CredentialRow label={t("subscription.username")} value={l2tp.username} />
              <CredentialRow label={t("subscription.password")} value={l2tp.password} />
            </div>
          ) : null}
          <ProtocolAppDownload protocol={protocol.protocol} apps={portal.apps} />
        </div>
      ) : null}
    </Card>
  );
}

export function SubscriptionPortalView({ token }: { token: string }) {
  const { t, locale } = useI18n();
  const { resolvedTheme } = useTheme();

  const portalQuery = useQuery({
    queryKey: ["subscription", token],
    queryFn: () => subscriptionPublicApi.portal(token),
    retry: false,
    staleTime: SUBSCRIPTION_PORTAL_STALE_MS,
    refetchOnMount: true,
    refetchOnWindowFocus: true,
    refetchInterval: (query) => {
      const err = query.state.error;
      if (err instanceof ApiError && err.status === 404) return false;
      return SUBSCRIPTION_PORTAL_POLL_MS;
    },
    refetchIntervalInBackground: false,
  });
  const [selectedNodeId, setSelectedNodeId] = useState<number | null>(null);
  const [activeCard, setActiveCard] = useState<{ protocol: ProtocolKey; token: string; nodeId: number | null } | null>(null);
  const portalRef = useRef<HTMLDivElement>(null);
  const openProtocol = activeCard?.token === token && activeCard.nodeId === selectedNodeId ? activeCard.protocol : null;
  const setProtocolOpen = useCallback((protocol: ProtocolKey, open: boolean) => {
    setActiveCard(current => open ? { protocol, token, nodeId: selectedNodeId }
      : current?.protocol === protocol && current.token === token && current.nodeId === selectedNodeId ? null : current);
  }, [token, selectedNodeId]);
  const jumpToProtocol = useCallback((protocol: ProtocolKey) => {
    setProtocolOpen(protocol, true);
    requestAnimationFrame(() => {
      portalRef.current?.querySelector<HTMLElement>(`[data-subscription-protocol-toggle="${protocol}"]`)
        ?.scrollIntoView({ behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "nearest" });
    });
  }, [setProtocolOpen]);

  const portal = portalQuery.data;

  useEffect(() => {
    if (!portal) return;
    const nodes = portal.nodes ?? [];
    if (nodes.length === 0) {
      setSelectedNodeId(portal.node_id);
      return;
    }
    setSelectedNodeId((prev) => {
      if (prev != null && nodes.some((n) => n.id === prev)) return prev;
      return portal.node_id ?? nodes[0]?.id ?? null;
    });
  }, [portal]);

  useEffect(() => {
    const previous = document.title;
    return () => {
      document.title = previous;
    };
  }, []);

  useLayoutEffect(() => {
    paintSubscriptionTheme(portal?.theme, resolvedTheme === "dark" ? "dark" : "light");
    const name = portal?.brand?.name?.trim();
    document.title = name || t("subscription.headerLabel");
  }, [portal?.theme, portal?.brand?.name, resolvedTheme, t]);

  useLayoutEffect(() => () => clearSubscriptionTheme(), []);

  useEffect(() => captureFavicons(), []);

  useEffect(() => {
    applyBrandFavicon(portal?.brand?.has_logo ? subLogoUrl(token, portal.brand.logo_rev) : null);
  }, [portal?.brand?.has_logo, portal?.brand?.logo_rev, token]);
  const traffic =
    portal != null
      ? formatTrafficBreakdown(
          portal.traffic_rx_bytes,
          portal.traffic_tx_bytes,
          portal.traffic_used_bytes,
          portal.traffic_limit_bytes,
          t,
        )
      : null;
  const invalidToken =
    portalQuery.error instanceof ApiError && portalQuery.error.status === 404;
  const error = invalidToken
    ? t("subscription.errorInvalid")
    : portalQuery.error && !portal
      ? t("subscription.loadError")
      : null;
  const refreshError = portalQuery.error && portal && !invalidToken
    ? t("subscription.refreshError")
    : null;
  const supportHref = telegramHref(portal?.brand?.support_contact ?? "");
  const channelHref = telegramHref(portal?.brand?.channel_url ?? "");

  return (
    <div ref={portalRef} className={`apd-neo-tokens ${shellStyles.root} ${panelLatinFont.variable} ${styles.portal}`} data-panel-redesign-shell data-subscription-portal>
      <header className={`app-header-glass ${styles.header}`}>
        <div className={styles.headerInner}>
          <div className="flex min-w-0 items-center gap-3">
            {portal?.brand?.has_logo ? (
              // eslint-disable-next-line @next/next/no-img-element
              <img
                src={subLogoUrl(token, portal.brand.logo_rev)}
                alt={portal.brand.name.trim() || t("subscription.headerLabel")}
                className="h-10 w-10 shrink-0 rounded-lg object-contain"
              />
            ) : null}
            <div className="min-w-0">
              <p dir="auto" className="truncate text-base font-semibold leading-tight">
                {portal?.brand?.name?.trim() || t("subscription.headerLabel")}
              </p>
            </div>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            <SubscriptionLocaleToggle />
            <SubscriptionThemeToggle />
          </div>
        </div>
      </header>

      <main className={styles.main}>
        {portalQuery.isLoading && !portal ? (
          <p className="text-base text-muted-foreground">{t("common.loading")}</p>
        ) : error ? (
          <Card className="overflow-hidden">
            <div className="p-6 py-10 text-center text-base text-destructive">{error}</div>
          </Card>
        ) : portal ? (
          <>
            {refreshError ? (
              <Card role="status" className="border-border bg-secondary/30 p-4 text-sm text-muted-foreground">
                {refreshError}
              </Card>
            ) : null}
            {portal.brand?.welcome_text ? (
              <p dir="auto" className="whitespace-pre-wrap text-sm leading-relaxed text-muted-foreground">
                {portal.brand.welcome_text}
              </p>
            ) : null}
            <Card className={`enterprise-card min-w-0 overflow-hidden ${styles.summary}`}>
              <div className="min-w-0 space-y-4 p-4 sm:p-6">
                <div className="flex min-w-0 flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                  <h1 className="user-name min-w-0 break-all text-xl font-semibold tracking-tight sm:text-2xl">
                    {portal.username}
                  </h1>
                  <div className="flex min-w-0 flex-wrap items-center gap-2 sm:max-w-[min(100%,16rem)] sm:justify-end">
                    <Badge variant={statusVariant(portal.status)} className="max-w-full">
                      {t(portal.status_reason
                        ? `subscription.policyReasons.${portal.status_reason}`
                        : `subscription.accountStatus.${portal.status}`)}
                    </Badge>
                    {portal.is_online ? (
                      <Badge variant="success" className="max-w-full gap-1.5">
                        <Wifi className="h-3.5 w-3.5 shrink-0" />
                        {t("common.online")}
                      </Badge>
                    ) : (
                      <Badge variant="secondary" className="max-w-full gap-1.5 text-muted-foreground">
                        <WifiOff className="h-3.5 w-3.5 shrink-0" />
                        {t("common.offline")}
                      </Badge>
                    )}
                  </div>
                </div>

                <div dir="ltr" className={styles.usageQuantity} data-subscription-usage>
                <UsageBar
                  usedBytes={portal.traffic_used_bytes}
                  limitBytes={portal.traffic_limit_bytes}
                  size="md"
                />
                </div>

                <div className={styles.trafficSplit}>
                  <div className={styles.trafficStat}>
                    <p className="flex min-w-0 items-center gap-1.5 text-xs font-medium text-muted-foreground">
                      <ArrowDown className={styles.metricIcon} aria-hidden />
                      <span className="min-w-0 truncate">{t("subscription.download")}</span>
                    </p>
                    <p className="mt-1 min-w-0 break-all font-semibold tabular-nums tracking-tight text-foreground">
                      <bdi dir="ltr" data-subscription-quantity>{traffic?.download ?? "—"}</bdi>
                    </p>
                  </div>
                  <div className={styles.trafficStat}>
                    <p className="flex min-w-0 items-center gap-1.5 text-xs font-medium text-muted-foreground">
                      <ArrowUp className={styles.metricIcon} aria-hidden />
                      <span className="min-w-0 truncate">{t("subscription.upload")}</span>
                    </p>
                    <p className="mt-1 min-w-0 break-all font-semibold tabular-nums tracking-tight text-foreground">
                      <bdi dir="ltr" data-subscription-quantity>{traffic?.upload ?? "—"}</bdi>
                    </p>
                  </div>
                </div>

                <dl className={styles.details}>
                  <div className="min-w-0">
                    <dt className="text-muted-foreground">{t("subscription.totalTraffic")}</dt>
                    <dd className="mt-0.5 min-w-0 break-words font-medium"><bdi dir="ltr" data-subscription-quantity>{traffic?.totalLine ?? "—"}</bdi></dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-muted-foreground">{t("subscription.lastOnline")}</dt>
                    <dd className="mt-0.5 min-w-0 break-words font-medium">
                      {formatLastOnline(portal.last_online_at, locale, t, portal.is_online)}
                    </dd>
                  </div>
                  <div className="min-w-0 sm:col-span-2">
                    <dt className="text-muted-foreground">{t("subscription.expires")}</dt>
                    <dd className="mt-0.5 min-w-0 break-words font-medium leading-snug">
                      {formatExpirySummary(
                        portal.expiry_at,
                        portal.expiry_days_left,
                        locale,
                        t,
                        portal.status,
                      )}
                    </dd>
                  </div>
                  <div className="min-w-0 sm:col-span-2">
                    <dt className="text-muted-foreground">{t("subscription.server")}</dt>
                    <dd className="mt-1 min-w-0">
                      {(portal.nodes?.length ?? 0) === 0 ? (
                        <p className="font-medium">—</p>
                      ) : (portal.nodes?.length ?? 0) === 1 ? (
                        <p className="min-w-0 break-words font-medium">{portal.nodes[0].name}</p>
                      ) : (
                        <DropdownSelect
                          value={String(selectedNodeId ?? "")}
                          onValueChange={(value) => setSelectedNodeId(Number(value))}
                          options={(portal.nodes ?? []).map((n) => ({
                            value: String(n.id),
                            label: n.name,
                          }))}
                          aria-label={t("subscription.server")}
                          className="w-full min-w-0"
                        />
                      )}
                    </dd>
                  </div>
                </dl>

                {portal.is_online && portal.online_protocols.length > 0 ? (
                  <div className="flex min-w-0 flex-wrap items-center gap-2 border-t border-border/70 pt-4">
                    <span className="text-sm text-muted-foreground">{t("subscription.connectedLabel")}</span>
                    {portal.protocols
                      .filter((p) => p.online)
                      .map((p) => (
                        <ConnectedProtocolBadge key={p.protocol} protocol={p} onActivate={() => { if (p.enabled) jumpToProtocol(p.protocol); }} />
                      ))}
                  </div>
                ) : null}
              </div>
            </Card>

            <div className={styles.protocols}>
              <h2 className="text-sm font-medium text-muted-foreground">{t("subscription.protocols")}</h2>
              {portal.protocols.length === 0 ? (
                <Card className="p-4 text-sm text-muted-foreground">{t("subscription.noProtocols")}</Card>
              ) : (
                portal.protocols.map((protocol) => (
                  <ProtocolCard
                    key={`${token}:${protocol.protocol}:${selectedNodeId ?? "default"}`}
                    protocol={protocol}
                    portal={portal}
                    token={token}
                    selectedNodeId={selectedNodeId}
                    open={openProtocol === protocol.protocol}
                    setOpen={(open) => setProtocolOpen(protocol.protocol, open)}
                  />
                ))
              )}
            </div>

            {(supportHref || channelHref) ? (
              <div className="flex min-w-0 flex-wrap gap-2">
                {supportHref ? (
                  <Button asChild variant="outline" className="min-w-0 flex-1">
                    <a href={supportHref} target="_blank" rel="noopener noreferrer">
                      {t("subscription.support")}
                    </a>
                  </Button>
                ) : null}
                {channelHref ? (
                  <Button asChild variant="outline" className="min-w-0 flex-1">
                    <a href={channelHref} target="_blank" rel="noopener noreferrer">
                      {t("subscription.channel")}
                    </a>
                  </Button>
                ) : null}
              </div>
            ) : null}

            <p className="text-center text-xs text-muted-foreground">
              {t("subscription.keepPrivate")}
            </p>
          </>
        ) : null}
      </main>
    </div>
  );
}
