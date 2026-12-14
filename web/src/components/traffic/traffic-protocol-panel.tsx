"use client";

import { Layers } from "lucide-react";
import { useI18n } from "@/components/providers/i18n-provider";
import { EmptyState } from "@/components/enterprise/empty-state";
import { protocolBadge, protocolLabel } from "@/lib/protocol-labels";
import { cn, formatBytes } from "@/lib/utils";
import type { ProtocolTrafficBreakdown } from "@/types/api";

const PROTOCOL_COLORS: Record<string, string> = {
  openvpn: "var(--protocol-openvpn)",
  wireguard: "var(--protocol-wireguard)",
  anyconnect: "var(--protocol-cisco)",
  l2tp_ipsec: "var(--protocol-l2tp)",
  l2tp: "var(--protocol-l2tp)",
};

function protocolBadgeClass(protocol: string): string {
  const map: Record<string, string> = {
    openvpn: "protocol-openvpn",
    wireguard: "protocol-wireguard",
    anyconnect: "protocol-cisco",
    l2tp_ipsec: "protocol-l2tp",
    l2tp: "protocol-l2tp",
  };
  return map[protocol] ?? "protocol-cisco";
}

interface TrafficProtocolPanelProps {
  items: ProtocolTrafficBreakdown[];
  className?: string;
}

export function TrafficProtocolPanel({ items, className }: TrafficProtocolPanelProps) {
  const { t } = useI18n();
  const total = items.reduce((sum, item) => sum + item.total_bytes, 0);

  if (items.length === 0) {
    return (
      <EmptyState
        icon={Layers}
        title={t("traffic.noProtocolTitle")}
        description={t("traffic.noProtocolDesc")}
        className="py-10"
      />
    );
  }

  return (
    <div className={cn("space-y-4", className)}>
      {total > 0 ? <div className="flex h-2.5 overflow-hidden rounded-full bg-sunken">
        {items.map((item) => {
          const width = (item.total_bytes / total) * 100;
          return (
            <div
              key={item.protocol}
              className="h-full transition-all duration-500 first:rounded-l-full last:rounded-r-full"
              style={{
                width: `${width}%`,
                backgroundColor: PROTOCOL_COLORS[item.protocol] ?? "var(--accent)",
              }}
              title={`${protocolLabel(item.protocol)} ${width.toFixed(1)}%`}
            />
          );
        })}
      </div> : null}

      <ul className="divide-y divide-border/50">
        {items.map((item) => {
          const pct = total > 0 ? (item.total_bytes / total) * 100 : 0;
          const color = PROTOCOL_COLORS[item.protocol] ?? "var(--accent)";

          return (
            <li key={item.protocol} className="flex items-center gap-3 py-3 first:pt-0 last:pb-0">
              <span className={cn("protocol-badge shrink-0", protocolBadgeClass(item.protocol))}>
                {protocolBadge(item.protocol)}
              </span>

              <div className="min-w-0 flex-1">
                <div className="flex items-center justify-between gap-3">
                  <span className="truncate text-sm font-medium">{protocolLabel(item.protocol)}</span>
                  <span className="shrink-0 text-sm font-semibold tabular-nums">
                    {formatBytes(item.total_bytes)}
                  </span>
                </div>
                <div className="mt-1.5 h-1 overflow-hidden rounded-full bg-sunken">
                  <div
                    className="h-full rounded-full transition-all duration-500"
                    style={{ width: `${pct}%`, backgroundColor: color }}
                  />
                </div>
                <p className="mt-1 text-xs text-muted-foreground">
                  {pct.toFixed(1)}% · ↓ {formatBytes(item.rx_bytes)} · ↑ {formatBytes(item.tx_bytes)}
                </p>
              </div>
            </li>
          );
        })}
      </ul>
    </div>
  );
}
