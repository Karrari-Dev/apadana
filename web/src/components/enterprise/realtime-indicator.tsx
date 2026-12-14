"use client";

import { StatusDot } from "@/components/enterprise/status-dot";
import { useI18n } from "@/components/providers/i18n-provider";
import { cn } from "@/lib/utils";
import type { RealtimeStatus } from "@/hooks/use-realtime";
import { normalizeRealtimeStatus } from "@/lib/realtime-status";

const LABEL_KEY = {
  live: "common.realtimeLive",
  connecting: "common.realtimeConnecting",
  polling: "common.realtimePolling",
  offline: "common.realtimeOffline",
} as const;

export function RealtimeIndicator({
  status,
  className,
}: {
  status: RealtimeStatus;
  className?: string;
}) {
  const { t } = useI18n();
  const view = normalizeRealtimeStatus(status);
  const label = t(LABEL_KEY[view]);

  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border border-border bg-secondary/80 px-2.5 py-1 text-[10px] font-medium uppercase tracking-wide text-muted-foreground",
        className,
      )}
      aria-live="polite"
      aria-label={`${t("common.realtimeLive")}: ${label}`}
    >
      <StatusDot
        variant={
          view === "live" ? "success" : view === "connecting" ? "info" : view === "polling" ? "warning" : "muted"
        }
        pulse={view !== "offline"}
      />
      {label}
    </span>
  );
}
