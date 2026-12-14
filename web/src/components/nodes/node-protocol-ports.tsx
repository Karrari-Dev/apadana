"use client";

import { ProtocolBadge } from "@/components/users/protocol-badge";
import { useI18n } from "@/components/providers/i18n-provider";
import { nodeProtocolPortLines, nodeProtocolPortsSummary } from "@/lib/node-protocol-ports";
import type { Node } from "@/types/api";
import { cn } from "@/lib/utils";

export function NodeProtocolPortsBlock({
  node,
  compact = false,
}: {
  node: Node;
  compact?: boolean;
}) {
  const { t } = useI18n();
  const lines = nodeProtocolPortLines(node);
  if (lines.length === 0) return null;

  const defaultLabel = t("nodes.ports.panelDefault");

  return (
    <div className={cn("space-y-1.5", compact ? "text-xs" : "text-sm")}>
      <p className="text-xs font-medium text-muted-foreground">{t("nodes.ports.title")}</p>
      <div className="flex flex-col gap-1">
        {lines.map((line) => (
          <div
            key={line.id}
            className="flex min-w-0 items-center justify-between gap-2 rounded-md surface-field px-2 py-1.5"
          >
            <ProtocolBadge protocol={line.id} className="text-[10px] px-1.5 py-0" />
            <span
              className={cn(
                "min-w-0 break-all text-end font-mono text-xs tabular-nums",
                line.usesPanelDefault && !line.text ? "text-muted-foreground" : "font-medium",
              )}
              title={line.usesPanelDefault && !line.text ? defaultLabel : undefined}
            >
              {line.usesPanelDefault && !line.text
                ? defaultLabel
                : line.text || "—"}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function NodeProtocolPortsCell({ node }: { node: Node }) {
  const { t } = useI18n();
  const lines = nodeProtocolPortLines(node);
  if (lines.length === 0) {
    return <span className="text-xs text-muted-foreground">—</span>;
  }

  const summary = nodeProtocolPortsSummary(lines, t("nodes.ports.panelDefault"));

  return (
    <span className="text-xs font-mono tabular-nums" title={summary}>
      {summary.length > 36 ? `${summary.slice(0, 34)}…` : summary}
    </span>
  );
}
