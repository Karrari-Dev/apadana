"use client";

import { CircleAlert } from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { useI18n } from "@/components/providers/i18n-provider";
import { cn } from "@/lib/utils";
import type { PanelEventSummary } from "@/types/api";

function StatCard({
  label,
  value,
  icon: Icon,
}: {
  label: string;
  value: number | string;
  icon: typeof CircleAlert;
}) {
  return (
    <Card className="enterprise-card min-w-0 overflow-hidden">
      <CardContent className="flex items-center justify-between gap-3 p-4 sm:p-5">
        <div className="min-w-0">
          <p className="stat-value">{value}</p>
          <p className="mt-1.5 truncate text-xs text-muted-foreground">{label}</p>
        </div>
        <div
          className={cn(
            "flex h-10 w-10 shrink-0 items-center justify-center rounded-[13px] shadow-[var(--apd-neo-control-inset)]",
            "bg-destructive/15 text-destructive",
          )}
        >
          <Icon className="h-5 w-5" aria-hidden />
        </div>
      </CardContent>
    </Card>
  );
}

export function LogSummaryCards({ summary, loading }: { summary?: PanelEventSummary; loading?: boolean }) {
  const { t } = useI18n();
  if (loading) {
    return (
      <div className="grid min-w-0 grid-cols-1 gap-3">
        <Card className="enterprise-card h-[88px] animate-pulse bg-muted/30" />
      </div>
    );
  }

  return (
    <div className="grid min-w-0 grid-cols-1 gap-3 sm:max-w-xs">
      <StatCard label={t("logs.summaryErrors")} value={summary?.error_count ?? "—"} icon={CircleAlert} />
    </div>
  );
}
