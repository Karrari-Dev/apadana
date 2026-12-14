"use client";

import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ScrollText } from "lucide-react";
import { StatusDot } from "@/components/enterprise/status-dot";
import { NodeProtocolLogDialog } from "@/components/nodes/node-protocol-log-dialog";
import { useI18n } from "@/components/providers/i18n-provider";
import { protocolBadge } from "@/lib/protocol-labels";
import { nodesApi } from "@/lib/api/endpoints";
import {
  hasProtocolDiagnostics,
  parseNodeProtocolStatuses,
  type NodeProtocolId,
} from "@/lib/node-protocol-status";
import type { Node } from "@/types/api";
import { cn } from "@/lib/utils";

export function NodeProtocolStatusRow({
  node,
  compact = false,
}: {
  node: Node;
  compact?: boolean;
}) {
  const { t } = useI18n();
  const [logProtocol, setLogProtocol] = useState<NodeProtocolId | null>(null);
  const [logOpen, setLogOpen] = useState(false);

  const liveQuery = useQuery({
    queryKey: ["nodes", node.id, "protocol-status"],
    queryFn: () => nodesApi.protocolStatus(node.id),
    enabled: logOpen && node.status !== "provisioning",
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    retry: 1,
  });

  const live = liveQuery.data ?? null;
  const statuses = parseNodeProtocolStatuses(node, live, t);
  const showRow = hasProtocolDiagnostics(node, live) || node.status !== "offline";

  if (!showRow) return null;

  function openLogs(protocol: NodeProtocolId) {
    setLogProtocol(protocol);
    setLogOpen(true);
  }

  return (
    <>
      <div className={cn("space-y-1.5", compact ? "text-xs" : "text-sm")}>
        <div className="flex min-w-0 items-center justify-between gap-2">
          <p className="min-w-0 break-words text-xs font-medium text-muted-foreground">{t("nodes.protocol.label")}</p>
          {liveQuery.isError ? (
            <p className="min-w-0 break-words text-end text-[10px] text-info">{t("nodes.protocol.liveUnavailable")}</p>
          ) : null}
        </div>
        <div className="flex flex-wrap gap-1.5">
          {statuses.map((item) => (
            <button
              key={item.id}
              type="button"
              disabled={!item.installed}
              onClick={() => item.installed && openLogs(item.id)}
              title={
                item.installed
                  ? t("nodes.protocol.clickForLogs", {
                      protocol: item.label,
                      status: item.statusText,
                    })
                  : t("nodes.protocol.notInstalled", { protocol: item.label })
              }
              className={cn(
                "inline-flex items-center gap-1.5 rounded-md border border-border px-2 py-1 transition-colors",
                item.installed
                  ? "surface-field hover:bg-accent/50 cursor-pointer"
                  : "opacity-50 cursor-not-allowed",
              )}
            >
              <StatusDot variant={item.variant} pulse={item.variant === "success"} />
              <span className="font-medium">{protocolBadge(item.id)}</span>
              {!compact && item.installed ? (
                <span className="max-w-[5rem] truncate text-muted-foreground">{item.statusText}</span>
              ) : null}
              {item.installed ? <ScrollText className="h-3 w-3 text-muted-foreground" /> : null}
            </button>
          ))}
        </div>
      </div>

      <NodeProtocolLogDialog
        node={node}
        protocol={logProtocol}
        open={logOpen}
        onOpenChange={(open) => {
          setLogOpen(open);
          if (!open) setLogProtocol(null);
        }}
      />
    </>
  );
}

export function NodeProtocolStatusCell({ node }: { node: Node }) {
  const { t } = useI18n();
  const [logProtocol, setLogProtocol] = useState<NodeProtocolId | null>(null);
  const [logOpen, setLogOpen] = useState(false);

  const liveQuery = useQuery({
    queryKey: ["nodes", node.id, "protocol-status"],
    queryFn: () => nodesApi.protocolStatus(node.id),
    enabled: logOpen && node.status !== "provisioning",
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    retry: 1,
  });

  const statuses = parseNodeProtocolStatuses(node, liveQuery.data ?? null, t).filter((s) => s.installed);

  function openLogs(protocol: NodeProtocolId) {
    setLogProtocol(protocol);
    setLogOpen(true);
  }

  return (
    <>
      <div className="flex flex-wrap items-center gap-1">
        {statuses.length === 0 ? (
          <span className="text-xs text-muted-foreground">—</span>
        ) : (
          statuses.map((item) => (
            <button
              key={item.id}
              type="button"
              title={t("nodes.protocol.viewLogs", { protocol: item.label, status: item.statusText })}
              onClick={() => openLogs(item.id)}
              className="inline-flex items-center gap-1 rounded px-1 py-0.5 hover:bg-accent/50"
            >
              <StatusDot variant={item.variant} pulse={item.variant === "success"} />
              <span className="text-[10px] font-medium">{protocolBadge(item.id)}</span>
            </button>
          ))
        )}
      </div>
      <NodeProtocolLogDialog
        node={node}
        protocol={logProtocol}
        open={logOpen}
        onOpenChange={(open) => {
          setLogOpen(open);
          if (!open) setLogProtocol(null);
        }}
      />
    </>
  );
}
