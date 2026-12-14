"use client";

import { useI18n } from "@/components/providers/i18n-provider";
import { cn } from "@/lib/utils";
import { StatusDot } from "@/components/enterprise/status-dot";

export function OnlineStatus({ online, className }: { online: boolean; className?: string }) {
  const { t } = useI18n();
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 text-xs font-medium",
        online ? "text-success" : "text-muted-foreground",
        className,
      )}
    >
      <StatusDot variant={online ? "success" : "muted"} pulse={online} />
      {online ? t("users.status.online") : t("users.status.offline")}
    </span>
  );
}
