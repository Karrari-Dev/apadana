"use client";

import { useI18n } from "@/components/providers/i18n-provider";
import { cn } from "@/lib/utils";
import {
  connectionCapUnlimited,
  formatUserConnections,
} from "@/lib/user-connections";
import type { ConnectionLimitMode } from "@/types/api";

export function UserConnectionsCell({
  live,
  maxConnections,
  mode,
  className,
}: {
  live: number | null | undefined;
  maxConnections: number | null | undefined;
  mode?: ConnectionLimitMode | null;
  className?: string;
}) {
  const { t } = useI18n();
  const liveSafe = live != null && Number.isFinite(live) ? Math.max(0, Math.floor(live)) : null;
  const unlimited = connectionCapUnlimited(maxConnections, mode);
  const cap = unlimited ? null : maxConnections;
  const over = cap != null && liveSafe != null && liveSafe > cap;
  const full = cap != null && liveSafe != null && liveSafe === cap && liveSafe > 0;
  const maxLabel = unlimited ? t("common.unlimited") : String(cap);
  const hint = liveSafe == null ? t("users.connections.unknownHint") : unlimited
    ? t("users.connections.unlimitedHint", { live: liveSafe })
    : t("users.connections.ratioHint", { live: liveSafe, max: maxLabel });
  return (
    <span
      dir="ltr"
      className={cn(
        "inline-block whitespace-nowrap tabular-nums tracking-tight",
        (liveSafe == null || liveSafe === 0) && "text-muted-foreground",
        full && "text-warning",
        over && "text-destructive",
        className,
      )}
      title={hint}
      aria-label={hint}
    >
      {formatUserConnections(liveSafe, maxConnections, mode)}
    </span>
  );
}
