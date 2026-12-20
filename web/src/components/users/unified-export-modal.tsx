"use client";

import shellStyles from "@/components/layout/panel-shell.module.css";
import styles from "./users.module.css";
import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, Download, Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { CopyButton } from "@/components/enterprise/copy-button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { DialogSelect } from "@/components/ui/dropdown-select";
import { downloadQrPng, downloadText } from "@/lib/download";
import { protocolBadge, protocolLabel } from "@/lib/protocol-labels";
import { isResellerProtocolAllowed } from "@/lib/reseller-scope";
import { useResellerScope } from "@/hooks/use-reseller-scope";
import { nodeDisplayName } from "@/lib/node-utils";
import { usersApi } from "@/lib/api/endpoints";
import {
  exportQueryKey,
  fetchUserExport,
  prefetchUserExportAllProtocols,
  userExportNodesKey,
} from "@/lib/export-prefetch";
import { ApiError } from "@/lib/api/client";
import { QUERY_STALE_MS } from "@/lib/realtime-config";
import { WireGuardQr } from "@/components/users/wireguard-qr";
import type { User } from "@/types/api";
import { toast } from "sonner";
import { useI18n } from "@/components/providers/i18n-provider";
import { cn } from "@/lib/utils";
import { wireGuardConfigCount } from "@/lib/wireguard-configs";

interface UnifiedExportModalProps {
  user: User;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

type ProtocolKey = "openvpn" | "wireguard" | "anyconnect" | "l2tp";

const PROTOCOLS: {
  key: ProtocolKey;
  enabled: (u: User) => boolean;
}[] = [
  { key: "openvpn", enabled: (u) => u.openvpn_enabled },
  { key: "wireguard", enabled: (u) => u.wireguard_enabled },
  { key: "anyconnect", enabled: (u) => u.anyconnect_enabled },
  { key: "l2tp", enabled: (u) => u.l2tp_ipsec_enabled },
];

const PROTOCOL_TAB_CLASS: Record<ProtocolKey, string> = {
  openvpn: "protocol-openvpn",
  wireguard: "protocol-wireguard",
  anyconnect: "protocol-cisco",
  l2tp: "protocol-l2tp",
};

function CredentialRow({
  label,
  value,
  copiedLabel,
  mono = true,
}: {
  label: string;
  value: string | null | undefined;
  copiedLabel: string;
  mono?: boolean;
}) {
  if (!value) {
    return null;
  }

  return (
    <div className={styles.exportCredential} data-panel-readonly-field>
      <div className="min-w-0 flex-1">
        <p className="text-[10px] font-medium uppercase tracking-wide text-muted-foreground">{label}</p>
        <p className={cn(mono ? "mt-0.5 break-all font-mono text-sm" : "mt-0.5 text-sm", /username/i.test(label) && "user-name")}>{value}</p>
      </div>
      <CopyButton value={value} label={copiedLabel} variant="outline" size="sm" />
    </div>
  );
}

function ProtocolPanel({
  protocol,
  user,
  nodeId,
  nodesLoading,
  active,
  open,
}: {
  protocol: (typeof PROTOCOLS)[number];
  user: User;
  nodeId: number;
  nodesLoading: boolean;
  active: boolean;
  open: boolean;
}) {
  const [qrDownloading, setQrDownloading] = useState(false);
  const [openFile, setOpenFile] = useState<string | null>(null);
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const fullLabel = protocolLabel(protocol.key);
  const copiedNamed = (label: string) => t("common.copiedNamed", { label });
  const exportEnabled = open && active && !!nodeId && protocol.enabled(user);
  useEffect(() => { setOpenFile(null); }, [nodeId]);

  const exportQuery = useQuery({
    queryKey: exportQueryKey(user.id, protocol.key, nodeId),
    queryFn: () => fetchUserExport(protocol.key, user.id, nodeId),
    enabled: exportEnabled,
    staleTime: QUERY_STALE_MS,
    gcTime: 300_000,
    refetchInterval: (query) => {
      if (protocol.key !== "wireguard" || !exportEnabled) return false;
      const current = query.state.data;
      if (!current || current.kind !== "file") return 2_000;
      const ready = current.profiles?.length || 1;
      const expected = wireGuardConfigCount(user.max_connections, user.connection_limit_mode);
      return ready === expected ? false : 2_000;
    },
    refetchOnMount: active ? "always" : false,
    retry: (failureCount, error) => {
      const isNotReadyYet = error instanceof ApiError && error.status === 503;
      return isNotReadyYet && failureCount < 6;
    },
    retryDelay: (attemptIndex) => Math.min(1000 * (attemptIndex + 1), 3000),
  });

  const openvpnDualEnabled =
    exportEnabled &&
    protocol.key === "openvpn" &&
    exportQuery.data?.kind === "file" &&
    exportQuery.data.filename.toLowerCase().endsWith("-udp.ovpn");
  const tcpExportQuery = useQuery({
    queryKey: [...exportQueryKey(user.id, protocol.key, nodeId), "tcp"],
    queryFn: () => usersApi.exportOpenVpn(user.id, nodeId, "tcp"),
    enabled: openvpnDualEnabled,
    staleTime: QUERY_STALE_MS,
    gcTime: 300_000,
    refetchOnMount: active ? "always" : false,
    retry: false,
  });
  const tcpData = openvpnDualEnabled ? tcpExportQuery.data ?? null : null;

  const {
    data: exportData,
    error: exportErr,
    isError: exportIsError,
    isPending: exportIsPending,
    isFetching: exportIsFetching,
    refetch: refetchExport,
  } = exportQuery;
  const waitingForExport =
    exportEnabled && !exportData && !exportIsError && (exportIsPending || exportIsFetching);
  const loading = nodesLoading || waitingForExport;
  const data = exportData ?? null;
  const error =
    exportErr instanceof ApiError
      ? exportErr.message
      : exportErr instanceof Error
        ? exportErr.message
        : null;
  const resyncMutation = useMutation({
    mutationFn: () => usersApi.resyncNode(user.id, nodeId),
    onSuccess: async (result) => {
      toast.success(
        result.queued ? t("users.sync.resyncQueued") : t("users.sync.resyncApplied"),
      );
      await queryClient.invalidateQueries({ queryKey: ["users", user.id] });
      await queryClient.invalidateQueries({ queryKey: ["users"] });
      window.setTimeout(
        () => {
          void refetchExport();
        },
        result.queued ? 2500 : 0,
      );
    },
    onError: (err) => {
      if (err instanceof ApiError && err.status === 429) {
        toast.error(t("users.sync.resyncRateLimited"));
        return;
      }
      toast.error(err instanceof ApiError ? err.message : t("users.sync.failed"));
    },
  });

  if (!protocol.enabled(user)) {
    return (
      <p className="py-8 text-center text-sm text-muted-foreground">
        {t("users.exportModal.notEnabled", { protocol: fullLabel })}
      </p>
    );
  }

  if (nodesLoading || (active && loading)) {
    return (
      <div className="space-y-3">
        <Skeleton className="h-10 w-full" />
        <Skeleton className="h-10 w-full" />
        <Skeleton className="h-32 w-full" />
      </div>
    );
  }

  if (!nodeId) {
    return (
      <p className="py-8 text-center text-sm text-muted-foreground">{t("users.exportModal.noServerNode")}</p>
    );
  }

  if (!data) {
    return (
      <div className="space-y-3 py-4 text-center text-sm">
        <p className="break-all text-destructive">{error ?? t("users.exportModal.loadFailed")}</p>
        <Button
          size="sm"
          variant="outline"
          disabled={resyncMutation.isPending || !nodeId}
          onClick={() => resyncMutation.mutate()}
        >
          {t("common.retry")}
        </Button>
      </div>
    );
  }

  if (data.kind === "anyconnect") {
    return (
      <div className={styles.exportCredentials}>
        <CredentialRow label={t("users.exportModal.username")} value={data.username} copiedLabel={copiedNamed(t("users.exportModal.username"))} />
        <CredentialRow label={t("users.exportModal.server")} value={data.server} copiedLabel={copiedNamed(t("users.exportModal.server"))} />
        {data.password ? <CredentialRow label={t("users.exportModal.password")} value={data.password} copiedLabel={copiedNamed(t("users.exportModal.password"))} /> : null}
      </div>
    );
  }

  if (data.kind === "l2tp") {
    return (
      <div className={styles.exportCredentials}>
        <CredentialRow label={t("users.exportModal.serverAddress")} value={data.server} copiedLabel={copiedNamed(t("users.exportModal.serverAddress"))} />
        <CredentialRow label={t("users.exportModal.psk")} value={data.ipsec_psk} copiedLabel={copiedNamed(t("users.exportModal.psk"))} />
        <CredentialRow label={t("users.exportModal.username")} value={data.username} copiedLabel={copiedNamed(t("users.exportModal.username"))} />
        {data.password ? <CredentialRow label={t("users.exportModal.password")} value={data.password} copiedLabel={copiedNamed(t("users.exportModal.password"))} /> : null}
      </div>
    );
  }

  const fileBase = data.filename.replace(/\.[^.]+$/, "") || user.username;

  async function handleQrDownload() {
    if (!data || data.kind !== "file" || !data.qr) return;
    setQrDownloading(true);
    try {
      await downloadQrPng(`${fileBase}-qr`, data.qr);
      toast.success(t("users.exportModal.qrDownloaded"));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("users.exportModal.qrFailed"));
    } finally {
      setQrDownloading(false);
    }
  }

  function handleFileDownload() {
    if (!data || data.kind !== "file") return;
    downloadText(data.filename, data.content);
    toast.success(t("users.exportModal.configDownloaded", { protocol: fullLabel }));
  }

  if (protocol.key === "openvpn") {
    const filename = data.filename.endsWith(".ovpn") ? data.filename : `${user.username}.ovpn`;
    const tcpFilename = tcpData?.filename.endsWith(".ovpn") ? tcpData.filename : `${user.username}-tcp.ovpn`;
    return (
      <div className={styles.protocolExportBody}>
        <p className="text-sm text-muted-foreground">{t("users.exportModal.openvpnHint")}</p>
        <div className="space-y-2">
          <CredentialRow label={t("users.exportModal.username")} value={user.username} copiedLabel={copiedNamed(t("users.exportModal.username"))} />
          <CredentialRow label={t("users.exportModal.password")} value={data.password} copiedLabel={copiedNamed(t("users.exportModal.password"))} />
        </div>
        <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap">
          <Button className="w-full sm:w-auto" data-openvpn-export-transport="udp" onClick={handleFileDownload}>
            <Download className="h-4 w-4" />
            {t("users.exportModal.downloadFile", { filename })}
          </Button>
          {tcpData ? (
            <Button
              className="w-full sm:w-auto"
              variant="outline"
              data-openvpn-export-transport="tcp"
              onClick={() => {
                downloadText(tcpFilename, tcpData.content);
                toast.success(t("users.exportModal.configDownloaded", { protocol: fullLabel }));
              }}
            >
              <Download className="h-4 w-4" />
              {t("users.exportModal.downloadFile", { filename: tcpFilename })}
            </Button>
          ) : null}
        </div>
      </div>
    );
  }

  const wgProfiles = data.profiles && data.profiles.length > 0
    ? data.profiles
    : [{ filename: data.filename, content: data.content, qr: data.qr }];
  const wgExpected = wireGuardConfigCount(user.max_connections, user.connection_limit_mode);
  const readyHint = wgExpected > wgProfiles.length ? (
    <p className="text-xs text-muted-foreground">{t("users.exportModal.wireguardReady", { ready: wgProfiles.length, total: wgExpected })}</p>
  ) : null;
  if (protocol.key === "wireguard" && wgProfiles.length > 1) {
    return (
      <div className={styles.protocolExportBody}>
        <p className="text-sm text-muted-foreground">{t("users.exportModal.wireguardListHint")}</p>
        {readyHint}
        <div className={styles.wgProfiles}>
          {wgProfiles.map((profile, profileIndex) => {
            const name = profile.filename || String(profileIndex);
            const fileOpen = openFile === name;
            return (
              <div key={name} className={styles.wgFile} data-wireguard-export-file={profile.filename}>
                <button
                  type="button"
                  className={styles.wgFileToggle}
                  data-wireguard-export-toggle={profile.filename}
                  aria-expanded={fileOpen}
                  onClick={() => setOpenFile(fileOpen ? null : name)}
                >
                  <span dir="ltr">{profile.filename || t("users.exportModal.wireguardProfile", { n: profileIndex + 1 })}</span>
                  <ChevronDown className={cn(styles.mark, "h-4 w-4 shrink-0 transition-transform", fileOpen && "rotate-180")} />
                </button>
                {fileOpen ? (
                  <div className={styles.wgFileBody}>
                    {profile.qr ? (
                      <button
                        type="button"
                        onClick={() => {
                          const base = profile.filename.replace(/\.[^.]+$/, "") || user.username;
                          setQrDownloading(true);
                          void downloadQrPng(`${base}-qr`, profile.qr!).then(() => toast.success(t("users.exportModal.qrDownloaded"))).catch((e: unknown) => {
                            toast.error(e instanceof Error ? e.message : t("users.exportModal.qrFailed"));
                          }).finally(() => setQrDownloading(false));
                        }}
                        disabled={qrDownloading}
                        className={styles.qrCard}
                        title={t("users.exportModal.qrTitle")}
                      >
                        {qrDownloading ? <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" /> : <WireGuardQr payload={profile.qr} size={160} />}
                        <span className="text-xs text-muted-foreground">{t("users.exportModal.tapQr")}</span>
                      </button>
                    ) : null}
                    <Button type="button" onClick={() => { downloadText(profile.filename, profile.content); toast.success(t("users.exportModal.configDownloaded", { protocol: fullLabel })); }}>
                      <Download className="h-4 w-4" />
                      {t("users.exportModal.downloadFile", { filename: profile.filename })}
                    </Button>
                  </div>
                ) : null}
              </div>
            );
          })}
        </div>
      </div>
    );
  }

  const wgFilename = data.filename.endsWith(".conf") ? data.filename : `${user.username}.conf`;
  return (
    <div className={styles.protocolExportBody}>
      <p className="text-sm text-muted-foreground">{t("users.exportModal.wireguardHint")}</p>
      {readyHint}
      {data.qr && (
        <button
          type="button"
          onClick={() => void handleQrDownload()}
          disabled={qrDownloading}
          className={styles.qrCard}
          title={t("users.exportModal.qrTitle")}
        >
          {qrDownloading ? (
            <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
          ) : (
            <WireGuardQr payload={data.qr} size={220} />
          )}
          <span className="text-xs text-muted-foreground">{t("users.exportModal.tapQr")}</span>
        </button>
      )}
      <Button variant="outline" className="w-full sm:w-auto" onClick={handleFileDownload}>
        <Download className="h-4 w-4" />
        {t("users.exportModal.downloadFile", { filename: wgFilename })}
      </Button>
    </div>
  );
}

export function UnifiedExportModal({ user, open, onOpenChange }: UnifiedExportModalProps) {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const { allowedProtocols } = useResellerScope();
  const enabledProtocols = useMemo(
    () =>
      PROTOCOLS.filter(
        (p) => p.enabled(user) && isResellerProtocolAllowed(allowedProtocols, p.key),
      ),
    [user, allowedProtocols],
  );
  const defaultTab = enabledProtocols[0]?.key ?? "openvpn";
  const [tab, setTab] = useState<ProtocolKey>(defaultTab);

  const nodesQuery = useQuery({
    queryKey: userExportNodesKey(user.id),
    queryFn: () => usersApi.listNodes(user.id),
    enabled: open,
    staleTime: QUERY_STALE_MS,
    refetchOnMount: false,
  });

  const assignedNodes = useMemo(() => nodesQuery.data ?? [], [nodesQuery.data]);
  const [selectedNodeId, setSelectedNodeId] = useState(0);
  const nodesLoading = nodesQuery.isLoading && !nodesQuery.data;
  const nodesFailed = nodesQuery.isError && !nodesQuery.data;

  useEffect(() => {
    if (!open) return;
    setTab(defaultTab);
    const first = assignedNodes[0]?.id ?? 0;
    setSelectedNodeId((prev) =>
      prev && assignedNodes.some((node) => node.id === prev) ? prev : first,
    );
  }, [open, defaultTab, assignedNodes]);

  const nodeId = selectedNodeId || assignedNodes[0]?.id || 0;

  useEffect(() => {
    if (!open || !nodeId) return;
    void prefetchUserExportAllProtocols(queryClient, user, nodeId);
  }, [open, user, nodeId, queryClient]);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent initialFocus="content" data-users-modal="export" className={`apd-neo-tokens min-h-0 overflow-hidden ${shellStyles.dialog} ${styles.dialog}`}>
        <DialogHeader className={styles.dialogHeader}>
          <DialogTitle>
            {t("users.export")} — <span className="user-name">{user.username}</span>
          </DialogTitle>
          <DialogDescription>{t("users.exportModal.description")}</DialogDescription>
        </DialogHeader>
        <div className={styles.dialogBody}>
        {assignedNodes.length > 1 && (
          <div className="space-y-2">
            <p className="text-sm font-medium">{t("users.exportModal.serverNode")}</p>
            <DialogSelect
              value={String(selectedNodeId)}
              onValueChange={(v) => setSelectedNodeId(Number(v))}
              options={assignedNodes.map((n) => ({
                value: String(n.id),
                label: nodeDisplayName(n),
              }))}
            />
          </div>
        )}
        {nodesFailed && (
          <div role="alert" className="space-y-3 text-sm">
            <p className="text-destructive">
              {nodesQuery.error instanceof Error ? nodesQuery.error.message : t("users.exportModal.loadFailed")}
            </p>
            <Button
              variant="outline"
              disabled={nodesQuery.isFetching}
              onClick={() => void nodesQuery.refetch()}
            >
              {t("common.retry")}
            </Button>
          </div>
        )}
        {!nodesFailed && !nodesLoading && assignedNodes.length === 0 && (
          <p className="text-sm text-muted-foreground">{t("users.exportModal.noNodes")}</p>
        )}
        {nodesFailed ? null : enabledProtocols.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("users.exportNoProtocols")}</p>
        ) : (
        <Tabs value={tab} onValueChange={(v) => setTab(v as ProtocolKey)}>
          <TabsList
            className={cn(
              "grid h-auto w-full min-w-0 gap-1 overflow-hidden flex-nowrap",
              enabledProtocols.length <= 2 ? "grid-cols-2" : "grid-cols-2 sm:grid-cols-4",
            )}
          >
            {enabledProtocols.map((p) => (
              <TabsTrigger
                key={p.key}
                value={p.key}
                className={cn("export-protocol-tab text-xs sm:text-sm", PROTOCOL_TAB_CLASS[p.key])}
              >
                {protocolBadge(p.key)}
              </TabsTrigger>
            ))}
          </TabsList>
          {enabledProtocols.map((p) => (
            <TabsContent key={p.key} value={p.key} className="mt-4">
              <ProtocolPanel
                protocol={p}
                user={user}
                nodeId={nodeId}
                nodesLoading={nodesLoading}
                active={open && tab === p.key}
                open={open}
              />
            </TabsContent>
          ))}
        </Tabs>
        )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
