"use client";

import Link from "next/link";
import { ArrowDown, ArrowUp, Server, UserRound } from "lucide-react";
import { usePanelPath } from "@/components/providers/panel-prefix-provider";
import { EmptyState } from "@/components/enterprise/empty-state";
import { cn, formatBytes } from "@/lib/utils";
import type { TrafficRankItem } from "@/types/api";

type RankKind = "user" | "node";

interface TrafficRankBoardProps {
  items: TrafficRankItem[];
  kind: RankKind;
  emptyTitle?: string;
  emptyDescription?: string;
  className?: string;
}

function initials(label: string): string {
  const parts = label.trim().split(/[\s._-]+/).filter(Boolean);
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
  return label.slice(0, 2).toUpperCase();
}

function rankTone(index: number): string {
  if (index === 0) return "bg-accent/15 text-accent-text border-accent/25";
  if (index === 1) return "bg-accent/10 text-accent-text border-accent/20";
  if (index === 2) return "bg-muted text-foreground border-border";
  return "bg-sunken text-muted-foreground border-border/70";
}

function RankRow({
  item,
  rank,
  maxBytes,
  href,
  kind,
}: {
  item: TrafficRankItem;
  rank: number;
  maxBytes: number;
  href?: string;
  kind: RankKind;
}) {
  const share = maxBytes > 0 ? (item.total_bytes / maxBytes) * 100 : 0;
  const barWidth = maxBytes > 0 ? Math.max(4, share) : 0;

  const name = href ? (
    <Link
      href={href}
      className={cn(
        "truncate font-medium",
        kind === "user"
          ? "user-name hover:underline"
          : "text-foreground transition-colors hover:text-accent-text",
      )}
    >
      {item.label}
    </Link>
  ) : (
    <span className={cn("truncate font-medium", kind === "user" && "user-name")}>{item.label}</span>
  );

  return (
    <li className="group rounded-lg border border-transparent px-2 py-2.5 transition-colors hover:border-border/60 hover:bg-muted/40">
      <div className="flex items-start gap-3">
        <span
          className={cn(
            "mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-md border text-xs font-semibold tabular-nums",
            rankTone(rank - 1),
          )}
          aria-hidden
        >
          {rank}
        </span>

        <div
          className={cn(
            "liquid-avatar flex h-9 w-9 shrink-0 items-center justify-center border text-xs font-semibold",
            kind === "user"
              ? "border-accent/20 bg-accent/10 text-accent-text"
              : "border-accent/20 bg-accent/10 text-accent-text",
          )}
          aria-hidden
        >
          {initials(item.label)}
        </div>

        <div className="min-w-0 flex-1">
          <div className="flex items-center justify-between gap-3">
            {name}
            <span className="shrink-0 text-sm font-semibold tabular-nums tracking-tight">
              {formatBytes(item.total_bytes)}
            </span>
          </div>

          <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-sunken">
            <div
              className="h-full rounded-full bg-gradient-to-r from-accent/80 to-accent transition-all duration-500"
              style={{ width: `${barWidth}%` }}
            />
          </div>

          <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-muted-foreground">
            <span className="inline-flex items-center gap-1">
              <ArrowDown className="h-3 w-3 text-info/80" aria-hidden />
              {formatBytes(item.rx_bytes)}
            </span>
            <span className="inline-flex items-center gap-1">
              <ArrowUp className="h-3 w-3 text-success/80" aria-hidden />
              {formatBytes(item.tx_bytes)}
            </span>
            <span className="tabular-nums">{Number(share.toFixed(1))}% of leader</span>
          </div>
        </div>
      </div>
    </li>
  );
}

export function TrafficRankBoard({
  items,
  kind,
  emptyTitle = "No traffic recorded",
  emptyDescription = "Usage appears here once collectors account bandwidth.",
  className,
}: TrafficRankBoardProps) {
  const path = usePanelPath();
  const maxBytes = items[0]?.total_bytes ?? 0;
  const Icon = kind === "user" ? UserRound : Server;

  if (items.length === 0) {
    return (
      <EmptyState
        icon={Icon}
        title={emptyTitle}
        description={emptyDescription}
        className="py-10"
      />
    );
  }

  return (
    <ol className={cn("space-y-1", className)}>
      {items.map((item, index) => (
        <RankRow
          key={item.id}
          item={item}
          rank={index + 1}
          maxBytes={maxBytes}
          kind={kind}
          href={kind === "user" ? path(`/users/${item.id}`) : undefined}
        />
      ))}
    </ol>
  );
}
