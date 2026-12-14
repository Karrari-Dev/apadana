"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient, keepPreviousData } from "@tanstack/react-query";
import { ArrowLeftRight, Clock, Cpu, FileText, HardDrive, Layers3, MemoryStick, Network, RefreshCw, RotateCw, Server } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { Skeleton } from "@/components/ui/skeleton";
import { ServiceJournalDialog } from "@/components/dashboard/service-journal-dialog";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { systemApi } from "@/lib/api/endpoints";
import { canRestartServices } from "@/lib/permissions";
import { HOST_METRICS_POLL_MS, SERVICE_RESTART_TIMEOUT_MS } from "@/lib/realtime-config";
import { managedServiceLabel } from "@/lib/service-labels";
import { ApiError } from "@/lib/api/client";
import { cn, formatDuration, formatMemoryUsage, formatUsagePair } from "@/lib/utils";
import type { HostStatus, ServiceStatus } from "@/types/api";

const CORE_IDS = ["panel", "local-node", "postgresql", "network"] as const;
const PROTOCOL_ORDER = ["openvpn", "wireguard", "anyconnect", "l2tp"] as const;

function sortByIdOrder<T extends { id: string }>(items: T[], order: readonly string[]): T[] {
  const rank = new Map(order.map((id, index) => [id, index]));
  return [...items].sort((a, b) => (rank.get(a.id) ?? 99) - (rank.get(b.id) ?? 99));
}

function metricTone(percent: number): string {
  if (percent >= 90) return "[&>div]:bg-destructive";
  if (percent >= 75) return "[&>div]:bg-warning";
  return "[&>div]:bg-info";
}

function statusTone(status: string): string {
  if (status === "active") return "text-success";
  if (status === "failed") return "text-destructive";
  return "text-muted-foreground";
}

function MetricTile({
  title,
  percent,
  subtitle,
  icon: Icon,
  loading,
}: {
  title: string;
  percent: number;
  subtitle?: string;
  icon: typeof Cpu;
  loading?: boolean;
}) {
  return (
    <div data-host-metric className="min-w-0 rounded-lg surface-field p-3">
      <div data-metric-heading className="mb-2 flex items-center justify-between gap-2">
        <div data-metric-label className="flex min-w-0 items-center gap-2 text-sm font-medium text-muted-foreground">
          <Icon className="h-4 w-4 shrink-0" />
          <span className="truncate">{title}</span>
        </div>
        {loading ? (
          <Skeleton className="h-6 w-14" />
        ) : (
          <span data-metric-value className="shrink-0 text-lg font-semibold tabular-nums">{percent.toFixed(1)}%</span>
        )}
      </div>
      {loading ? (
        <Skeleton className="h-1.5 w-full" />
      ) : (
        <Progress value={percent} className={cn("h-1.5", metricTone(percent))} />
      )}
      {subtitle && !loading && (
        <p dir="auto" className="mt-2 break-words text-xs text-muted-foreground tabular-nums">{subtitle}</p>
      )}
    </div>
  );
}

function RefreshAge({ updatedAt, label }: { updatedAt: number; label: (seconds: number) => string }) {
  const [, setClock] = useState(0);

  useEffect(() => {
    const id = setInterval(() => setClock((c) => c + 1), 1000);
    return () => clearInterval(id);
  }, []);

  const seconds = Math.max(0, Math.floor((Date.now() - updatedAt) / 1000));
  return (
    <span className="text-[10px] text-muted-foreground tabular-nums">
      {label(seconds)}
    </span>
  );
}

type DisplayService = {
  id: string;
  unit: string;
  status: string;
  journalId: string;
  restartId: string;
};

function mergeServicesForDisplay(services: ServiceStatus[]): DisplayService[] {
  const byId = new Map(services.map((svc) => [svc.id, svc]));
  const out: DisplayService[] = [];
  const seen = new Set<string>();

  for (const svc of services) {
    if (svc.id === "ipsec" || svc.id === "l2tp") {
      if (seen.has("l2tp")) continue;
      seen.add("l2tp");
      const l2tp = byId.get("l2tp");
      const ipsec = byId.get("ipsec");
      if (!l2tp && !ipsec) continue;
      const statuses = [l2tp?.status, ipsec?.status].filter(Boolean) as string[];
      let status = "inactive";
      if (statuses.every((s) => s === "active")) status = "active";
      else if (statuses.some((s) => s === "failed")) status = "failed";
      else if (statuses.some((s) => s === "unknown")) status = "unknown";
      out.push({
        id: "l2tp",
        unit: l2tp?.unit ?? ipsec?.unit ?? "xl2tpd",
        status,
        journalId: "l2tp",
        restartId: "l2tp",
      });
      continue;
    }
    if (seen.has(svc.id)) continue;
    seen.add(svc.id);
    out.push({
      id: svc.id,
      unit: svc.unit,
      status: svc.status,
      journalId: svc.id,
      restartId: svc.id,
    });
  }
  return out;
}

export function ServerPanel() {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const canRestart = canRestartServices(useAdminSession()?.permissions);
  const [restartingId, setRestartingId] = useState<string | null>(null);
  const [manualRefreshing, setManualRefreshing] = useState(false);
  const [journalServiceId, setJournalServiceId] = useState<string | null>(null);
  const journalTriggerRef = useRef<HTMLButtonElement | null>(null);

  function serviceLabel(id: string): string {
    return managedServiceLabel(id, t);
  }

  function statusLabel(status: string): string {
    if (status === "active") return t("dashboard.server.statusRunning");
    if (status === "inactive") return t("dashboard.server.statusStopped");
    if (status === "failed") return t("dashboard.server.statusFailed");
    return status;
  }

  const hostQuery = useQuery({
    queryKey: ["system", "host"],
    queryFn: () => systemApi.hostStatus(),
    staleTime: 0,
    gcTime: 60_000,
    placeholderData: keepPreviousData,
    refetchInterval: HOST_METRICS_POLL_MS,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: false,
    refetchOnReconnect: true,
    retry: 2,
  });

  const lastRefreshAt = hostQuery.dataUpdatedAt > 0 ? hostQuery.dataUpdatedAt : null;

  async function handleManualRefresh() {
    setManualRefreshing(true);
    try {
      const data = await systemApi.hostStatus({ fresh: true });
      queryClient.setQueryData<HostStatus>(["system", "host"], data);
    } catch (e) {
      toast.error(e instanceof ApiError ? e.message : t("dashboard.server.refreshFailed"));
    } finally {
      setManualRefreshing(false);
    }
  }

  const restartMutation = useMutation({
    mutationFn: (serviceId: string) =>
      systemApi.restartService(serviceId, SERVICE_RESTART_TIMEOUT_MS),
    onMutate: (serviceId) => {
      setRestartingId(serviceId);
    },
    onSuccess: (result) => {
      const label = serviceLabel(result.service_id);
      if (result.ok === false) {
        const tail = (result.log_tail ?? []).slice(-6).join("\n");
        toast.error(t("dashboard.server.restartFailed", { label }), {
          description: tail || result.message,
        });
      } else if (result.message === "restarting" || result.service_id === "panel") {
        toast.success(t("dashboard.server.restartPending", { label }), {
          description: t("dashboard.server.restartPendingDesc"),
        });
      } else {
        toast.success(t("dashboard.server.restartSuccess", { label }));
      }
      void queryClient.invalidateQueries({ queryKey: ["system", "host"] });
      void queryClient.invalidateQueries({ queryKey: ["nodes"] });
    },
    onError: (e: Error, serviceId) => {
      const definitiveRejection = e instanceof ApiError && e.status >= 400 && e.status < 500;
      if (serviceId === "panel" && !definitiveRejection) {
        toast.warning(t("dashboard.server.panelRestartPending"), {
          description: t("dashboard.server.panelRestartPendingDesc"),
        });
        void queryClient.invalidateQueries({ queryKey: ["system", "host"] });
        return;
      }
      toast.error(e instanceof ApiError ? e.message : t("common.error"));
    },
    onSettled: () => {
      setRestartingId(null);
    },
  });

  const host = hostQuery.data;
  const loading = hostQuery.isLoading && !host;
  const displayServices = useMemo(
    () => mergeServicesForDisplay(host?.services ?? []),
    [host?.services],
  );
  const coreServices = sortByIdOrder(
    displayServices.filter((svc) => (CORE_IDS as readonly string[]).includes(svc.id)),
    CORE_IDS,
  );
  const protocolServices = sortByIdOrder(
    displayServices.filter((svc) => !(CORE_IDS as readonly string[]).includes(svc.id)),
    PROTOCOL_ORDER,
  );
  const connectionIssue = hostQuery.isError && host;
  const swapTotal = host?.swap_total_bytes ?? 0;
  const swapPercent = host?.swap_percent ?? 0;

  function renderServiceRow(svc: DisplayService) {
    const label = serviceLabel(svc.id);
    const active = svc.status === "active";
    const isRestarting = restartingId === svc.restartId;
    return (
      <div
        key={svc.id}
        data-service-row
        className="flex min-w-0 items-center justify-between gap-3"
      >
        <div data-service-identity className="flex min-w-0 flex-1 items-center gap-2">
          <span
            className={cn(
              "h-2 w-2 shrink-0 rounded-full",
              active ? "bg-success" : svc.status === "failed" ? "bg-destructive" : "bg-muted-foreground/40",
            )}
            aria-hidden
          />
          <div data-service-name className="min-w-0">
            <span className="block break-words text-sm font-medium">{label}</span>
            <span data-service-status className={cn("block text-xs", statusTone(svc.status))}>
              {isRestarting ? t("dashboard.server.restarting") : statusLabel(svc.status)}
            </span>
          </div>
        </div>
        <div data-service-actions className="flex shrink-0 items-center gap-2">
          <Button
            data-overview-action
            type="button"
            data-panel-icon-button
            variant="outline"
            size="icon"
            className="h-8 w-8"
            aria-label={`${label} ${t("dashboard.server.logs")}`}
            title={`${label} ${t("dashboard.server.logs")}`}
            onClick={(event) => {
              journalTriggerRef.current = event.currentTarget;
              setJournalServiceId(svc.journalId);
            }}
          >
            <FileText className="h-3.5 w-3.5" aria-hidden />
          </Button>
          <Button
            data-overview-action
            data-panel-icon-button
            type="button"
            variant="outline"
            size="icon"
            className="h-8 w-8"
            aria-label={`${label} ${t("dashboard.server.restart")}`}
            title={`${label} ${t("dashboard.server.restart")}`}
            disabled={!canRestart || restartingId !== null}
            onClick={() => restartMutation.mutate(svc.restartId)}
          >
            <RotateCw className={cn("h-3.5 w-3.5", isRestarting && "animate-spin")} aria-hidden />
          </Button>
        </div>
      </div>
    );
  }

  return (
    <Card className="enterprise-card" id="server-services">
      <CardHeader data-server-header className="flex flex-col items-stretch gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div data-server-title className="flex min-w-0 items-center gap-3">
          <span data-server-icon><Server className="h-5 w-5 shrink-0" aria-hidden /></span>
          <CardTitle className="text-base">{t("dashboard.server.title")}</CardTitle>
        </div>
        <div data-server-toolbar className="flex min-w-0 flex-wrap items-center gap-3">
          <div data-server-uptime className="flex min-w-0 items-center gap-2 text-xs text-muted-foreground">
            <Clock className="h-4 w-4 shrink-0" aria-hidden />
            <span>{t("dashboard.server.uptime")}</span>
            {loading ? <Skeleton className="h-4 w-16" /> : (
              <span className="font-medium tabular-nums text-foreground">{host ? formatDuration(host.uptime_seconds) : "—"}</span>
            )}
          </div>
          <div data-server-refresh className="flex items-center gap-3">
            {lastRefreshAt ? (
              <RefreshAge
                updatedAt={lastRefreshAt}
                label={(seconds) => t("dashboard.server.updatedAgo", { seconds })}
              />
            ) : null}
            <Button
              data-overview-action
              data-panel-icon-button
              variant="outline"
              size="sm"
              className="shrink-0"
              aria-label={t("dashboard.server.refresh")}
              onClick={() => void handleManualRefresh()}
              disabled={manualRefreshing}
            >
              <RefreshCw className={cn("h-4 w-4", manualRefreshing && "animate-spin")} />
              <span className="hidden sm:inline">{t("dashboard.server.refresh")}</span>
            </Button>
          </div>
        </div>
      </CardHeader>
      <CardContent data-server-content>
        {hostQuery.isError && !host ? (
          <div className="flex flex-col gap-2 rounded-lg border border-destructive/30 bg-destructive/5 p-4 text-sm">
            <p className="text-destructive">
              {hostQuery.error instanceof Error ? hostQuery.error.message : t("dashboard.server.loadError")}
            </p>
            <Button variant="outline" size="sm" className="w-fit" onClick={() => void handleManualRefresh()}>
              {t("dashboard.server.retry")}
            </Button>
          </div>
        ) : (
          <>
            {connectionIssue && (
              <div className="rounded-lg border border-info/25 bg-info/5 px-3 py-2 text-xs text-info">
                {t("dashboard.server.connectionStale")}
              </div>
            )}
            <div data-host-metrics className="grid min-w-0 gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5">
              <MetricTile
                title={t("dashboard.server.cpu")}
                percent={host?.cpu_percent ?? 0}
                loading={loading}
                icon={Cpu}
                subtitle={
                  host
                    ? t("dashboard.server.coresLoad", {
                        cores: host.cpu_cores ?? "—",
                        load: (host.load_average ?? 0).toFixed(2),
                      })
                    : undefined
                }
              />
              <MetricTile
                title={t("dashboard.server.ram")}
                percent={host?.memory_percent ?? 0}
                loading={loading}
                icon={MemoryStick}
                subtitle={
                  host?.memory_total_bytes
                    ? formatMemoryUsage(host.memory_used_bytes ?? 0, host.memory_total_bytes)
                    : undefined
                }
              />
              <MetricTile
                title={t("dashboard.server.swap")}
                percent={swapPercent}
                loading={loading}
                icon={ArrowLeftRight}
                subtitle={
                  swapTotal > 0
                    ? formatMemoryUsage(host?.swap_used_bytes ?? 0, swapTotal)
                    : t("dashboard.server.swapNotConfigured")
                }
              />
              <MetricTile
                title={t("dashboard.server.disk")}
                percent={host?.disk_percent ?? 0}
                loading={loading}
                icon={HardDrive}
                subtitle={
                  host?.disk_total_bytes
                    ? formatUsagePair(host.disk_used_bytes ?? 0, host.disk_total_bytes)
                    : undefined
                }
              />
            </div>
          </>
        )}

        {coreServices.length > 0 && (
          <section data-service-group="core" aria-labelledby="server-core-heading">
            <h3 id="server-core-heading" className="flex items-center gap-2 text-sm font-medium text-muted-foreground">
              <Layers3 className="h-4 w-4" aria-hidden />
              {t("dashboard.server.groupCore")}
            </h3>
            <div data-service-list>{coreServices.map(renderServiceRow)}</div>
          </section>
        )}

        {protocolServices.length > 0 && (
          <section data-service-group="protocols" aria-labelledby="server-protocols-heading">
            <h3 id="server-protocols-heading" className="flex items-center gap-2 text-sm font-medium text-muted-foreground">
              <Network className="h-4 w-4" aria-hidden />
              {t("dashboard.server.groupProtocols")}
            </h3>
            <div data-service-list>{protocolServices.map(renderServiceRow)}</div>
          </section>
        )}
      </CardContent>

      <ServiceJournalDialog
        returnFocusRef={journalTriggerRef}
        serviceId={journalServiceId}
        serviceLabel={journalServiceId ? serviceLabel(journalServiceId) : ""}
        open={!!journalServiceId}
        onOpenChange={(open) => {
          if (!open) setJournalServiceId(null);
        }}
      />
    </Card>
  );
}
