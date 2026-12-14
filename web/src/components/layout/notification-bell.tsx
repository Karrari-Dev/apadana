"use client";

import Link from "next/link";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Bell } from "lucide-react";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { usePanelPath } from "@/components/providers/panel-prefix-provider";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { useRealtime } from "@/hooks/use-realtime";
import { eventsApi } from "@/lib/api/endpoints";
import { translateSeverity, translateSource } from "@/lib/logs/labels";
import { canAccessLogs } from "@/lib/permissions";
import { LIST_REFRESH_MS, invalidateOnRealtimeEvent, isPassiveRealtimeReason } from "@/lib/realtime-config";
import { cn, formatDate } from "@/lib/utils";
const WINDOW_HOURS = 24;

function severityTone(severity: string): string {
  if (severity === "error" || severity === "critical") return "text-destructive";
  if (severity === "warning" || severity === "warn") return "text-warning";
  return "text-muted-foreground";
}

export function NotificationBell() {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const path = usePanelPath();
  const canSeeLogs = canAccessLogs(useAdminSession()?.permissions);

  const summaryQuery = useQuery({
    queryKey: ["panel-events", "summary", WINDOW_HOURS],
    queryFn: () => eventsApi.summary(WINDOW_HOURS),
    staleTime: 0,
    refetchInterval: LIST_REFRESH_MS,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: false,
    enabled: canSeeLogs,
  });

  const recentQuery = useQuery({
    queryKey: ["panel-events", "bell"],
    queryFn: () => eventsApi.list({ limit: 5, severity: "error" }),
    staleTime: 0,
    refetchInterval: LIST_REFRESH_MS,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: false,
    enabled: canSeeLogs,
  });

  useRealtime(
    "logs",
    (reason) => {
      if (isPassiveRealtimeReason(reason)) return;
      invalidateOnRealtimeEvent(queryClient, ["panel-events", "summary", WINDOW_HOURS], reason);
      invalidateOnRealtimeEvent(queryClient, ["panel-events", "bell"], reason);
    },
    undefined,
    canSeeLogs,
  );

  if (!canSeeLogs) return null;

  const errorCount = summaryQuery.data?.error_count ?? 0;
  const events = recentQuery.data?.items ?? [];

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon" className="relative" aria-label={t("logs.notifications")}>
          <Bell className="h-4 w-4" />
          {errorCount > 0 ? (
            <span className="absolute -end-0.5 -top-0.5 flex h-4 min-w-4 items-center justify-center rounded-full bg-destructive px-1 text-[10px] font-semibold leading-none text-destructive-foreground tabular-nums">
              {errorCount > 99 ? "99+" : errorCount}
            </span>
          ) : null}
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-80">
        <DropdownMenuLabel className="text-xs font-normal text-muted-foreground">
          {t("logs.bellWindow", { hours: WINDOW_HOURS })}:{" "}
          {t("logs.support.errorsCount", { count: errorCount })}
        </DropdownMenuLabel>
        <DropdownMenuSeparator />
        {events.length === 0 ? (
          <DropdownMenuItem disabled className="text-xs text-muted-foreground">
            {t("logs.noRecentEvents")}
          </DropdownMenuItem>
        ) : (
          events.map((event) => (
            <DropdownMenuItem key={event.id} asChild className="items-start gap-1">
              <Link href={path("/logs")} className="flex w-full flex-col">
                <span className="flex w-full items-center justify-between gap-2 text-[10px] uppercase tracking-wide">
                  <span className={cn("font-semibold", severityTone(event.severity))}>
                    {translateSeverity(event.severity, t)}
                  </span>
                  <span className="text-muted-foreground">{translateSource(event.source, t)}</span>
                </span>
                <span className="line-clamp-2 w-full text-xs">{event.message}</span>
                <span className="text-[10px] text-muted-foreground">
                  {formatDate(event.created_at)}
                </span>
              </Link>
            </DropdownMenuItem>
          ))
        )}
        <DropdownMenuSeparator />
        <DropdownMenuItem asChild>
          <Link href={path("/logs")} className="text-xs">
            {t("logs.viewAll")}
          </Link>
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
