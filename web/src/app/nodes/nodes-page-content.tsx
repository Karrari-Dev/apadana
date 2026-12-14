"use client";

import dynamic from "next/dynamic";
import { useState } from "react";
import { useQuery, useQueryClient, keepPreviousData } from "@tanstack/react-query";
import { LayoutGrid, List, Plus, RefreshCw, Settings, Trash2, Unplug, Upload, Users, WifiOff } from "lucide-react";
import { toast } from "sonner";
import { ApiError } from "@/lib/api/client";
import { EmptyState } from "@/components/enterprise/empty-state";
import { ErrorState } from "@/components/enterprise/error-state";
import { PageHeader } from "@/components/enterprise/page-header";
import { ShellHeading } from "@/components/layout/shell-heading";
import { StatusDot } from "@/components/enterprise/status-dot";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { NodeProtocolPortsBlock, NodeProtocolPortsCell } from "@/components/nodes/node-protocol-ports";
import { NodeProtocolStatusCell, NodeProtocolStatusRow } from "@/components/nodes/node-protocol-status-row";
import { useNodeJobs } from "@/components/nodes/node-job-provider";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { usePersistedViewMode } from "@/hooks/use-persisted-view-mode";
import { useRealtime } from "@/hooks/use-realtime";
import { nodesApi, sessionsApi } from "@/lib/api/endpoints";
import { canAssignAllUsersToNode, canProvisionNodes, canWriteNodes } from "@/lib/permissions";
import { CardGridSkeleton } from "@/components/enterprise/table-skeleton";
import { RealtimeIndicator } from "@/components/enterprise/realtime-indicator";
import { invalidateOnRealtimeEvent, isPassiveRealtimeReason, NODES_REFRESH_MS } from "@/lib/realtime-config";
import userStyles from "@/components/users/users.module.css";
import nodeStyles from "./nodes.module.css";
import {
  nodeAttention,
  nodeDeadLetterCount,
  nodeDotVariant,
  nodesNeedingAttention,
} from "@/lib/node-health-alert";
import { nodeDisplayName, metricFromNode } from "@/lib/node-utils";
import { PANEL_VERSION } from "@/lib/version";
import { cn, formatBytes, formatDate, formatDuration } from "@/lib/utils";
import type { Node } from "@/types/api";

const AddNodeDialog = dynamic(
  () => import("@/components/nodes/add-node-dialog").then((m) => m.AddNodeDialog),
  { ssr: false },
);
const EditNodeDialog = dynamic(
  () => import("@/components/nodes/edit-node-dialog").then((m) => m.EditNodeDialog),
  { ssr: false },
);
const RemoveNodeDialog = dynamic(
  () => import("@/components/nodes/remove-node-dialog").then((m) => m.RemoveNodeDialog),
  { ssr: false },
);
const MaintainNodeDialog = dynamic(
  () => import("@/components/nodes/maintain-node-dialog").then((m) => m.MaintainNodeDialog),
  { ssr: false },
);

function nodeStatusLabel(status: string, t: (key: string) => string): string {
  if (status === "active") return t("common.online");
  if (status === "provisioning") return t("nodes.statusInstalling");
  if (status === "failed") return t("nodes.statusFailed");
  if (status === "offline") return t("nodes.statusOffline");
  if (status === "degraded") return t("nodes.statusDegraded");
  if (status === "recovering") return t("nodes.statusRecovering");
  return status;
}

function metric(node: Node, key: string): string {
  const value = node.metrics?.[key];
  if (value == null) return "—";
  if (typeof value === "number") return `${value.toFixed(1)}%`;
  return String(value);
}


function AgentVersionLabel({ node }: { node: Node }) {
  const { t } = useI18n();
  const version = (node.agent_version ?? "").trim();
  if (!version) {
    return <span className="font-medium text-muted-foreground">{t("nodes.agent.unknown")}</span>;
  }
  const stale = version !== PANEL_VERSION;
  return (
    <span
      className={cn("min-w-0 break-words text-end font-medium", stale && "text-warning")}
      title={stale ? t("nodes.agent.updateHint", { version: PANEL_VERSION }) : undefined}
    >
      v{version}
      {stale ? t("nodes.agent.outdated") : ""}
    </span>
  );
}

function NodeCard({
  node,
  sessionCount,
  sessionTraffic,
  onRemove,
  onEdit,
  onSyncUsers,
  onReconnect,
  onUpdateAgent,
  syncing,
  canEdit,
  canProvision,
  canSyncAll,
}: {
  node: Node;
  sessionCount: number;
  sessionTraffic: number;
  onRemove: (node: Node) => void;
  onEdit: (node: Node) => void;
  onSyncUsers: (node: Node) => void;
  onReconnect: (node: Node) => void;
  onUpdateAgent: (node: Node) => void;
  syncing: boolean;
  canEdit: boolean;
  canProvision: boolean;
  canSyncAll: boolean;
}) {
  const { t } = useI18n();
  const online = node.status === "active";
  const attention = nodeAttention(node);
  const deadLetters = nodeDeadLetterCount(node);
  const dot = nodeDotVariant(node);

  return (
    <Card className="enterprise-card overflow-hidden">
      <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-2 pb-2">
        <div className="flex min-w-0 flex-1 items-start gap-2">
          <StatusDot variant={dot} pulse={online || node.status === "provisioning"} />
          <div className="min-w-0">
            <CardTitle className="break-words text-base">{nodeDisplayName(node)}</CardTitle>
            <p className="break-words text-xs text-muted-foreground">{node.region}</p>
          </div>
        </div>
        <Badge
          variant={
            dot === "success"
              ? "success"
              : dot === "warning"
                ? "warning"
                : dot === "danger"
                  ? "destructive"
                  : "secondary"
          }
        >
          {nodeStatusLabel(node.status, t)}
        </Badge>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {attention ? (
          <div
            className={cn(
              "rounded-md px-2.5 py-2 text-xs",
              attention.severity === "critical" ? "banner-destructive" : "banner-warning",
            )}
          >
            <p className="font-medium">{t(`nodes.attention.${attention.code}.title`)}</p>
            <p className="mt-1 opacity-90">
              {attention.code === "sync_stopped"
                ? t("nodes.attention.sync_stopped.desc", { count: deadLetters })
                : t(`nodes.attention.${attention.code}.desc`)}
            </p>
          </div>
        ) : null}
        <div className="grid min-w-0 grid-cols-3 gap-2 rounded-lg surface-sunken p-2 text-center text-xs">
          <div className="min-w-0">
            <p className="text-muted-foreground">{t("nodes.metrics.cpu")}</p>
            <p className="truncate font-semibold">{metric(node, "cpu_percent")}</p>
          </div>
          <div className="min-w-0">
            <p className="text-muted-foreground">{t("nodes.metrics.ram")}</p>
            <p className="truncate font-semibold">{metric(node, "memory_percent")}</p>
          </div>
          <div className="min-w-0">
            <p className="text-muted-foreground">{t("nodes.metrics.load")}</p>
            <p className="truncate font-semibold">{String(node.metrics?.load_average ?? "—")}</p>
          </div>
        </div>
        <div className="grid min-w-0 grid-cols-2 gap-2 text-xs">
          <div className="flex min-w-0 items-start justify-between gap-1 rounded-md surface-field px-2 py-1.5">
            <span className="min-w-0 break-words text-muted-foreground">{t("nodes.metrics.sessions")}</span>
            <span className="shrink-0 font-medium">{sessionCount}</span>
          </div>
          <div className="flex min-w-0 items-start justify-between gap-1 rounded-md surface-field px-2 py-1.5">
            <span className="min-w-0 break-words text-muted-foreground">{t("nodes.metrics.traffic")}</span>
            <span className="min-w-0 break-all text-end font-medium">{formatBytes(sessionTraffic)}</span>
          </div>
          <div className="flex min-w-0 items-start justify-between gap-1 rounded-md surface-field px-2 py-1.5">
            <span className="min-w-0 break-words text-muted-foreground">{t("nodes.metrics.uptime")}</span>
            <span className="min-w-0 break-words text-end font-medium">
              {(() => {
                const uptime = metricFromNode(node, "uptime_seconds");
                return uptime != null ? formatDuration(uptime) : "—";
              })()}
            </span>
          </div>
          <div className="flex min-w-0 items-start justify-between gap-1 rounded-md surface-field px-2 py-1.5">
            <span className="min-w-0 break-words text-muted-foreground">{t("nodes.metrics.heartbeat")}</span>
            <span className="min-w-0 break-words text-end">{formatDate(node.last_heartbeat_at)}</span>
          </div>
          <div className="flex min-w-0 items-start justify-between gap-1 rounded-md surface-field px-2 py-1.5 sm:col-span-2">
            <span className="min-w-0 break-words text-muted-foreground">{t("nodes.metrics.agentVersion")}</span>
            <AgentVersionLabel node={node} />
          </div>
          <div className="flex min-w-0 justify-between gap-2 rounded-md surface-field px-2 py-1.5 sm:col-span-2">
            <span className="shrink-0 text-muted-foreground">{t("nodes.metrics.configServer")}</span>
            <span className="min-w-0 truncate font-medium">
              {node.effective_customer_server_address || node.public_endpoint}
            </span>
          </div>
        </div>
        <NodeProtocolPortsBlock node={node} />
        <NodeProtocolStatusRow node={node} />
        {canEdit || canProvision || canSyncAll ? (
          <>
            {canEdit ? (
              <div className="flex min-w-0 flex-wrap gap-2">
                <Button variant="outline" size="sm" className="min-w-0 flex-1" onClick={() => onEdit(node)}>
                  <Settings className="h-4 w-4" />
                  {t("nodes.settings")}
                </Button>
              </div>
            ) : null}
            {canProvision ? (
              <div className="flex min-w-0 flex-col gap-2 sm:flex-row">
                <Button
                  variant={
                    attention && attention.code !== "sync_stopped"
                      ? "default"
                      : "outline"
                  }
                  size="sm"
                  className="min-w-0 w-full sm:flex-1"
                  disabled={node.status === "provisioning"}
                  onClick={() => onReconnect(node)}
                >
                  <Unplug className="h-4 w-4" />
                  {t("nodes.reconnect")}
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  className="min-w-0 w-full sm:flex-1"
                  disabled={node.status === "provisioning"}
                  onClick={() => onUpdateAgent(node)}
                >
                  <Upload className="h-4 w-4" />
                  {t("nodes.updateAgent")}
                </Button>
              </div>
            ) : null}
            {canSyncAll ? (
              <Button
                variant="outline"
                size="sm"
                className="w-full"
                disabled={syncing || node.status === "provisioning"}
                onClick={() => onSyncUsers(node)}
                title={t("nodes.table.syncUsersTitle")}
              >
                <Users className="h-4 w-4" />
                {syncing ? t("nodes.syncingUsers") : t("nodes.syncUsers")}
              </Button>
            ) : null}
            {canProvision ? (
              <Button
                variant="destructive"
                size="sm"
                className="w-full"
                onClick={() => onRemove(node)}
              >
                <Trash2 className="h-4 w-4" />
                {t("nodes.removeNode")}
              </Button>
            ) : null}
          </>
        ) : null}
      </CardContent>
    </Card>
  );
}

export default function NodesPageContent() {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const permissions = useAdminSession()?.permissions;
  const canWrite = canWriteNodes(permissions);
  const canProvision = canProvisionNodes(permissions);
  const canSyncAll = canAssignAllUsersToNode(permissions);
  const { jobs, openLog } = useNodeJobs();
  const { mode, setMode, ready } = usePersistedViewMode("apadana:nodes-view", "grid");
  const [addOpen, setAddOpen] = useState(false);
  const [removeNode, setRemoveNode] = useState<Node | null>(null);
  const [editNode, setEditNode] = useState<Node | null>(null);
  const [maintainNode, setMaintainNode] = useState<Node | null>(null);
  const [maintainAction, setMaintainAction] = useState<"reconnect" | "update_agent" | null>(null);
  const [syncingNodeId, setSyncingNodeId] = useState<number | null>(null);

  async function handleSyncUsers(node: Node) {
    setSyncingNodeId(node.id);
    try {
      const result = await nodesApi.syncUsers(node.id);
      toast.success(
        t("nodes.toasts.syncQueued", { count: result.users, node: nodeDisplayName(node) }),
      );
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t("nodes.toasts.syncError"));
    } finally {
      setSyncingNodeId(null);
      void queryClient.invalidateQueries({ queryKey: ["nodes"] });
    }
  }

  const nodesQuery = useQuery({
    queryKey: ["nodes"],
    queryFn: () => nodesApi.list(),
    staleTime: NODES_REFRESH_MS,
    refetchOnMount: true,
    refetchOnWindowFocus: false,
    placeholderData: keepPreviousData,
    refetchInterval: NODES_REFRESH_MS,
    refetchIntervalInBackground: false,
  });

  const sessionsQuery = useQuery({
    queryKey: ["sessions", "stats-by-node"],
    queryFn: () => sessionsApi.statsByNode(),
    staleTime: NODES_REFRESH_MS,
    refetchOnMount: true,
    refetchOnWindowFocus: false,
    placeholderData: keepPreviousData,
    refetchInterval: NODES_REFRESH_MS,
    refetchIntervalInBackground: false,
  });

  const { status: realtimeStatus } = useRealtime("nodes", (reason) => {
    if (isPassiveRealtimeReason(reason)) return;
    invalidateOnRealtimeEvent(queryClient, ["nodes"], reason);
    invalidateOnRealtimeEvent(queryClient, ["sessions"], reason);
  });

  const sessionByNode = new Map<number, { count: number; bytes: number }>();
  for (const s of sessionsQuery.data ?? []) {
    sessionByNode.set(s.node_id, { count: s.session_count, bytes: s.bytes_total });
  }

  const nodes = nodesQuery.data ?? [];
  const attentionNodes = nodesNeedingAttention(nodes);
  const globalFault = nodes.some((n) => Boolean(n.metrics?.control_plane_global_fault));

  return (
    <div className={userStyles.users}>
      {globalFault ? (
        <div className="rounded-lg banner-destructive px-4 py-3 text-sm">
          <p className="font-medium">{t("nodes.banners.globalFaultTitle")}</p>
          <p className="mt-1 text-xs opacity-90">{t("nodes.banners.globalFaultDesc")}</p>
        </div>
      ) : null}
      {attentionNodes.length > 0 ? (
        <div
          className={cn(
            "rounded-lg px-4 py-3 text-sm",
            attentionNodes.some((entry) => entry.attention?.severity === "critical")
              ? "banner-destructive"
              : "banner-warning",
          )}
        >
          <p className="font-medium">
            {t(
              attentionNodes.length === 1
                ? "nodes.banners.attentionTitle.one"
                : "nodes.banners.attentionTitle.other",
              { count: attentionNodes.length },
            )}
          </p>
          <ul className="mt-1 space-y-0.5 text-xs opacity-90">
            {attentionNodes.slice(0, 4).map((entry) => (
              <li key={entry.node.id}>
                {nodeDisplayName(entry.node)} —{" "}
                {t(`nodes.attention.${entry.attention?.code}.title`)}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      <ShellHeading>
        <PageHeader
          title={t("nodes.title")}
          description={t("nodes.remoteDescription")}
        />
      </ShellHeading>
      <div className={userStyles.pageActions}>
            <RealtimeIndicator status={realtimeStatus} />
            <div className="flex gap-1">
              <Button
                variant={mode === "grid" ? "secondary" : "ghost"}
                size="sm"
                onClick={() => setMode("grid")}
                aria-label={t("common.gridView")}
              >
                <LayoutGrid className="h-4 w-4" />
              </Button>
              <Button
                variant={mode === "table" ? "secondary" : "ghost"}
                size="sm"
                onClick={() => setMode("table")}
                aria-label={t("common.tableView")}
              >
                <List className="h-4 w-4" />
              </Button>
            </div>
            <Button
              variant="outline"
              size="sm"
              className="shrink-0"
              aria-label={t("common.refresh")}
              onClick={() => {
                void nodesQuery.refetch();
                void sessionsQuery.refetch();
              }}
            >
              <RefreshCw className="h-4 w-4" />
              <span className="hidden sm:inline">{t("common.refresh")}</span>
            </Button>
            {canProvision ? (
              <>
                <Button
                  onClick={() => {
                    const runningAdd = jobs.find(
                      (job) => job.status === "running" && job.kind === "provision",
                    );
                    if (runningAdd) openLog(runningAdd.job_id);
                    else setAddOpen(true);
                  }}
                >
                  <Plus className="h-4 w-4" />
                  {t("nodes.addNode")}
                </Button>
              </>
            ) : null}
      </div>

      <AddNodeDialog
        open={addOpen}
        onOpenChange={setAddOpen}
        onProvisioned={() => {
          void queryClient.invalidateQueries({ queryKey: ["nodes"] });
        }}
      />

      <RemoveNodeDialog
        node={removeNode}
        open={removeNode !== null}
        onOpenChange={(open) => {
          if (!open) setRemoveNode(null);
        }}
        onRemoved={() => {
          void queryClient.invalidateQueries({ queryKey: ["nodes"] });
          void queryClient.invalidateQueries({ queryKey: ["sessions"] });
        }}
      />

      <MaintainNodeDialog
        node={maintainNode}
        action={maintainAction}
        open={maintainNode !== null && maintainAction !== null}
        onOpenChange={(open) => {
          if (!open) {
            setMaintainNode(null);
            setMaintainAction(null);
          }
        }}
        onDone={() => {
          void queryClient.invalidateQueries({ queryKey: ["nodes"] });
        }}
      />

      <EditNodeDialog
        node={editNode}
        open={editNode !== null}
        onOpenChange={(open) => {
          if (!open) setEditNode(null);
        }}
        onSaved={() => {
          void queryClient.invalidateQueries({ queryKey: ["nodes"] });
        }}
      />

      {!ready || (nodesQuery.isLoading && nodes.length === 0) ? (
        <Card className="enterprise-card overflow-hidden">
          <CardContent className="px-3 pt-4 sm:px-6 sm:pt-6">
            <CardGridSkeleton count={3} />
          </CardContent>
        </Card>
      ) : nodesQuery.isError ? (
        <Card className="enterprise-card overflow-hidden">
          <CardContent className="px-3 py-8 sm:px-6">
            <ErrorState message={t("nodes.loadError")} onRetry={() => nodesQuery.refetch()} />
          </CardContent>
        </Card>
      ) : nodes.length === 0 ? (
        <Card className="enterprise-card overflow-hidden">
          <CardContent className="px-3 pt-4 sm:px-6 sm:pt-6">
            <EmptyState
              icon={WifiOff}
              title={t("nodes.emptyTitle")}
              description={t("nodes.emptyDesc")}
              action={
                canProvision ? (
                  <Button data-panel-primary-emphasis onClick={() => setAddOpen(true)}>
                    <Plus className="h-4 w-4" />
                    {t("nodes.addNode")}
                  </Button>
                ) : undefined
              }
            />
          </CardContent>
        </Card>
      ) : mode === "grid" ? (
        <div className="grid min-w-0 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {nodes.map((node) => {
            const stats = sessionByNode.get(node.id) ?? { count: 0, bytes: 0 };
            return (
              <NodeCard
                key={node.id}
                node={node}
                sessionCount={stats.count}
                sessionTraffic={stats.bytes}
                onRemove={setRemoveNode}
                onEdit={setEditNode}
                onSyncUsers={(n) => void handleSyncUsers(n)}
                onReconnect={(n) => {
                  setMaintainNode(n);
                  setMaintainAction("reconnect");
                }}
                onUpdateAgent={(n) => {
                  setMaintainNode(n);
                  setMaintainAction("update_agent");
                }}
                syncing={syncingNodeId === node.id}
                canEdit={canWrite}
                canProvision={canProvision}
                canSyncAll={canSyncAll}
              />
            );
          })}
        </div>
      ) : (
        <Card className="enterprise-card min-w-0 overflow-hidden">
          <CardContent className={nodeStyles.content}>
            <div className={nodeStyles.tableRegion}>
              <table className={nodeStyles.table}>
                <thead>
                  <tr>
                    <th>{t("nodes.columns.name")}</th>
                    <th>{t("nodes.columns.cpu")}</th>
                    <th>{t("nodes.columns.ram")}</th>
                    <th>{t("nodes.columns.protocols")}</th>
                    <th>{t("nodes.columns.ports")}</th>
                    <th>{t("nodes.columns.sessions")}</th>
                    <th>{t("nodes.columns.agent")}</th>
                    {canWrite || canProvision || canSyncAll ? <th className={nodeStyles.actionsHead}>{t("common.actions")}</th> : null}
                  </tr>
                </thead>
                <tbody>
                  {nodes.map((node) => {
                    const attention = nodeAttention(node);
                    return (
                      <tr key={node.id} className={`data-row ${nodeStyles.row}`} data-node-row={node.id}>
                        <td className={nodeStyles.identity}>
                          <div className={nodeStyles.nameLine}>
                            <StatusDot
                              variant={nodeDotVariant(node)}
                              pulse={node.status === "active" || node.status === "provisioning"}
                            />
                            <bdi className={nodeStyles.name} title={nodeDisplayName(node)}>{nodeDisplayName(node)}</bdi>
                          </div>
                          <div className={nodeStyles.meta}>
                            <span>{nodeStatusLabel(node.status, t)}</span>
                            {node.region ? <span>{node.region}</span> : null}
                          </div>
                          {attention ? (
                            <p className={nodeStyles.attention} data-severity={attention.severity}>
                              {t(`nodes.attention.${attention.code}.title`)}
                            </p>
                          ) : null}
                        </td>
                        <td className={nodeStyles.cpu}>
                          <span className={nodeStyles.label}>{t("nodes.columns.cpu")}</span>
                          <bdi dir="ltr">{metric(node, "cpu_percent")}</bdi>
                        </td>
                        <td className={nodeStyles.ram}>
                          <span className={nodeStyles.label}>{t("nodes.columns.ram")}</span>
                          <bdi dir="ltr">{metric(node, "memory_percent")}</bdi>
                        </td>
                        <td className={nodeStyles.protocols}>
                          <span className={nodeStyles.label}>{t("nodes.columns.protocols")}</span>
                          <NodeProtocolStatusCell node={node} />
                        </td>
                        <td className={nodeStyles.ports}>
                          <span className={nodeStyles.label}>{t("nodes.columns.ports")}</span>
                          <NodeProtocolPortsCell node={node} />
                        </td>
                        <td className={nodeStyles.sessions}>
                          <span className={nodeStyles.label}>{t("nodes.columns.sessions")}</span>
                          <bdi dir="ltr">{sessionByNode.get(node.id)?.count ?? 0}</bdi>
                        </td>
                        <td className={nodeStyles.agent}>
                          <span className={nodeStyles.label}>{t("nodes.columns.agent")}</span>
                          <AgentVersionLabel node={node} />
                          <span className={nodeStyles.heartbeat} title={t("nodes.columns.heartbeat")}>
                            {t("nodes.columns.heartbeat")}: <bdi dir="ltr">{formatDate(node.last_heartbeat_at)}</bdi>
                          </span>
                        </td>
                        {canWrite || canProvision || canSyncAll ? (
                          <td className={nodeStyles.actions}>
                              <div className={nodeStyles.actionGroup}>
                                {canWrite ? (
                                  <Button
                                    variant="secondary"
                                    size="sm"
                                    onClick={() => setEditNode(node)}
                                    title={t("nodes.table.settingsTitle")}
                                  >
                                    <Settings className="h-4 w-4" />
                                  </Button>
                                ) : null}
                                {canProvision ? (
                                  <>
                                    <Button
                                      variant="secondary"
                                      size="sm"
                                      disabled={node.status === "provisioning"}
                                      onClick={() => {
                                        setMaintainNode(node);
                                        setMaintainAction("reconnect");
                                      }}
                                      title={t("nodes.table.reconnectTitle")}
                                    >
                                      <Unplug className="h-4 w-4" />
                                    </Button>
                                    <Button
                                      variant="secondary"
                                      size="sm"
                                      disabled={node.status === "provisioning"}
                                      onClick={() => {
                                        setMaintainNode(node);
                                        setMaintainAction("update_agent");
                                      }}
                                      title={t("nodes.table.updateAgentTitle")}
                                    >
                                      <Upload className="h-4 w-4" />
                                    </Button>
                                  </>
                                ) : null}
                                {canSyncAll ? (
                                  <Button
                                    variant="secondary"
                                    size="sm"
                                    disabled={syncingNodeId === node.id || node.status === "provisioning"}
                                    onClick={() => void handleSyncUsers(node)}
                                    title={t("nodes.table.syncUsersTitle")}
                                  >
                                    <Users className="h-4 w-4" />
                                  </Button>
                                ) : null}
                                {canProvision ? (
                                  <Button
                                    variant="destructive"
                                    size="icon"
                                    className="h-8 w-8"
                                    onClick={() => setRemoveNode(node)}
                                    title={t("nodes.removeNode")}
                                  >
                                    <Trash2 className="h-4 w-4" />
                                  </Button>
                                ) : null}
                            </div>
                          </td>
                        ) : null}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
