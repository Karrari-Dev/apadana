"use client";

import { useMemo, useState } from "react";
import { useSearchParams } from "next/navigation";
import Link from "next/link";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ChevronDown,
  ChevronRight,
  CircleAlert,
  Copy,
  RefreshCw,
  Search,
} from "lucide-react";
import { toast } from "sonner";
import { EmptyState } from "@/components/enterprise/empty-state";
import { ErrorState } from "@/components/enterprise/error-state";
import { RealtimeIndicator } from "@/components/enterprise/realtime-indicator";
import { LogSummaryCards } from "@/components/logs/log-summary-cards";
import { SupportReportPanel } from "@/components/logs/support-report-panel";
import { ClearLogsButton } from "@/components/logs/clear-logs-dialog";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { usePanelPath } from "@/components/providers/panel-prefix-provider";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { keepFiltersMenuOpen, ListFiltersMenu } from "@/components/ui/list-filters-menu";
import {
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
} from "@/components/ui/dropdown-menu";
import { useI18n } from "@/components/providers/i18n-provider";
import { Skeleton } from "@/components/ui/skeleton";
import { useDebouncedValue } from "@/hooks/use-debounced-value";
import { useClipboard } from "@/hooks/use-clipboard";
import { useRealtime } from "@/hooks/use-realtime";
import { LIST_REFRESH_MS, invalidateOnRealtimeEvent, isPassiveRealtimeReason } from "@/lib/realtime-config";
import { eventsApi } from "@/lib/api/endpoints";
import { canPurgeLogs } from "@/lib/permissions";
import { formatEventBlock } from "@/lib/logs/support-report";
import {
  CONTEXT_DISPLAY_KEYS,
  translateContextField,
  translateEventOperatorHint,
  translateSeverity,
  translateSource,
} from "@/lib/logs/labels";
import { cn, formatDate } from "@/lib/utils";
import type { PanelEventEntry } from "@/types/api";

const SOURCE_ITEMS = [
  { value: "panel", labelKey: "logs.filters.sourcePanel" },
  { value: "agent", labelKey: "logs.filters.sourceAgent" },
  { value: "collector", labelKey: "logs.filters.sourceCollector" },
  { value: "sync", labelKey: "logs.filters.sourceSync" },
  { value: "openvpn", labelKey: "logs.filters.sourceOpenvpn" },
  { value: "wireguard", labelKey: "logs.filters.sourceWireguard" },
  { value: "anyconnect", labelKey: "logs.filters.sourceAnyconnect" },
  { value: "l2tp", labelKey: "logs.filters.sourceL2tp" },
] as const;

function severityIcon() {
  return CircleAlert;
}

function severityVariant(): "destructive" {
  return "destructive";
}

function contextLinks(
  context: Record<string, unknown>,
  path: (href: string) => string,
  t: (key: string, vars?: Record<string, string | number>) => string,
) {
  const links: { href: string; label: string }[] = [];
  const userId = context.user_id;
  if (typeof userId === "number" || (typeof userId === "string" && userId.trim())) {
    links.push({ href: path(`/users/${userId}`), label: t("logs.userLink", { id: String(userId) }) });
  }
  if (context.is_panel_host) {
    return links;
  }
  const nodeId = context.node_id;
  const nodeName = typeof context.node_name === "string" ? context.node_name : null;
  if (typeof nodeId === "number" || (typeof nodeId === "string" && nodeId.trim())) {
    links.push({
      href: path("/nodes"),
      label: nodeName
        ? t("logs.nodeLinkNamed", { name: nodeName, id: String(nodeId) })
        : t("logs.nodeLink", { id: String(nodeId) }),
    });
  }
  return links;
}

function displayContext(context: Record<string, unknown>): Record<string, unknown> {
  const rows = { ...context };
  if (rows.is_panel_host) {
    delete rows.node_id;
    delete rows.node_name;
  }
  delete rows.is_panel_host;
  return rows;
}

function StructuredContext({ context }: { context: Record<string, unknown> }) {
  const { t } = useI18n();
  const rows = CONTEXT_DISPLAY_KEYS.filter((key) => {
    const val = context[key];
    return val !== undefined && val !== null && val !== "";
  });

  if (rows.length === 0) return null;

  return (
    <dl className="grid gap-2 rounded-[12px] bg-[var(--apd-neo-surface)] p-3 text-xs shadow-[var(--apd-neo-field-inset)] sm:grid-cols-2">
      {rows.map((key) => (
        <div key={key}>
          <dt className="text-muted-foreground">{translateContextField(key, t)}</dt>
          <dd className="mt-0.5 font-mono break-all">{String(context[key])}</dd>
        </div>
      ))}
    </dl>
  );
}

function EventRow({ event, defaultOpen = false }: { event: PanelEventEntry; defaultOpen?: boolean }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(defaultOpen);
  const path = usePanelPath();
  const { copy } = useClipboard();
  const Icon = severityIcon();
  const links = contextLinks(event.context, path, t);
  const stack = typeof event.context.stack === "string" ? event.context.stack : null;
  const hint = translateEventOperatorHint(event.message, event.context, t);
  const shownContext = displayContext(event.context);
  const extraContext = Object.fromEntries(
    Object.entries(shownContext).filter(
      ([key]) => !CONTEXT_DISPLAY_KEYS.includes(key as (typeof CONTEXT_DISPLAY_KEYS)[number]) && key !== "stack",
    ),
  );

  return (
    <li className="overflow-hidden rounded-[15px] bg-[var(--apd-neo-surface)] shadow-[var(--apd-neo-user-row)]">
      <button
        type="button"
        className="flex w-full items-start gap-3 px-3 py-3 text-start"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
      >
        <Icon
          className={cn(
            "mt-0.5 h-4 w-4 shrink-0",
            event.severity === "error" && "text-destructive",
            event.severity === "warn" && "text-warning",
            event.severity === "info" && "text-info",
          )}
          aria-hidden
        />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant={severityVariant()} className="text-[10px] uppercase">
              {translateSeverity(event.severity, t)}
            </Badge>
            <Badge variant="outline" className="text-[10px]">
              {translateSource(event.source, t)}
            </Badge>
            <span className="text-xs text-muted-foreground">{formatDate(event.created_at)}</span>
          </div>
          <p className="mt-1 break-words text-sm leading-relaxed">{event.message}</p>
          {hint && !open && (
            <p className="mt-1 line-clamp-2 text-xs text-muted-foreground">{hint}</p>
          )}
          {event.logger_name && (
            <p className="mt-1 truncate font-mono text-[11px] text-muted-foreground">{event.logger_name}</p>
          )}
        </div>
        {open ? (
          <ChevronDown className="mt-1 h-4 w-4 shrink-0 text-muted-foreground" aria-hidden />
        ) : (
          <ChevronRight className="mt-1 h-4 w-4 shrink-0 text-muted-foreground rtl:rotate-180" aria-hidden />
        )}
      </button>
      {open && (
        <div className="space-y-3 px-3 pb-3 text-sm">
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-7 shrink-0 text-xs"
              onClick={() => void copy(formatEventBlock(event), t("logs.eventCopied"))}
            >
              <Copy className="h-3.5 w-3.5" />
              {t("logs.copyEvent")}
            </Button>
          </div>
          {hint && (
            <div className="rounded-[12px] bg-[var(--apd-neo-surface)] px-3 py-2 text-xs leading-relaxed text-muted-foreground shadow-[var(--apd-neo-control-inset)]">
              <span className="font-medium text-foreground">{t("logs.whatToCheck")} </span>
              {hint}
            </div>
          )}
          {links.length > 0 && (
            <div className="flex flex-wrap gap-2">
              {links.map((link) => (
                <Link
                  key={link.href}
                  href={link.href}
                  className="rounded-[10px] bg-[var(--apd-neo-surface)] px-2 py-1 text-xs text-[var(--panel-icon-accent)] shadow-[var(--apd-neo-control-inset)]"
                >
                  {link.label}
                </Link>
              ))}
            </div>
          )}
          <StructuredContext context={shownContext} />
          {Object.keys(extraContext).length > 0 && (
            <pre className="max-h-40 overflow-auto rounded-[12px] bg-[var(--apd-neo-surface)] p-3 font-mono text-[11px] leading-relaxed whitespace-pre-wrap break-all shadow-[var(--apd-neo-field-inset)]">
              {JSON.stringify(extraContext, null, 2)}
            </pre>
          )}
          {stack && (
            <div>
              <p className="mb-1 text-xs font-medium text-muted-foreground">{t("logs.stackTrace")}</p>
              <pre className="max-h-56 overflow-auto rounded-[12px] bg-[var(--apd-neo-surface)] p-3 font-mono text-[11px] leading-relaxed whitespace-pre-wrap shadow-[var(--apd-neo-field-inset)]">
                {stack}
              </pre>
            </div>
          )}
        </div>
      )}
    </li>
  );
}

function eventSearchText(raw: string): string {
  const clean = raw.replaceAll("\0", "");
  const encoder = new TextEncoder();
  if (encoder.encode(clean).length <= 128) return clean;
  let result = "";
  let bytes = 0;
  for (const point of clean) {
    bytes += encoder.encode(point).length;
    if (bytes > 128) break;
    result += point;
  }
  return result;
}

export function EventsFeedPanel() {
  const { t } = useI18n();
  const params = useSearchParams();
  const requestedSource = params.get("event_source");
  const source = SOURCE_ITEMS.find((item) => item.value === requestedSource)?.value ?? "all";
  const search = eventSearchText(params.get("event_q") ?? "");
  const debouncedSearch = useDebouncedValue(search, 300).trim();
  const filterKey = JSON.stringify([source, search]);
  const freshPagination = () => ({ filterKey, page: 1, cursors: new Map<number, number>() });
  const [storedPagination, setPagination] = useState(freshPagination);
  const pagination = storedPagination.filterKey === filterKey ? storedPagination : freshPagination();
  if (storedPagination !== pagination) setPagination(pagination);
  const { page, cursors: cursorMap } = pagination;
  const setPage = (page: number) => setPagination({ ...pagination, page });
  const cursor = cursorMap.get(page);
  const queryClient = useQueryClient();
  const canPurge = canPurgeLogs(useAdminSession()?.permissions);
  const live = page === 1 && source === "all" && !debouncedSearch.trim();

  const summaryQuery = useQuery({
    queryKey: ["panel-events", "summary", 168],
    queryFn: () => eventsApi.summary(168),
    staleTime: 0,
    refetchOnMount: true,
    refetchInterval: live ? LIST_REFRESH_MS : false,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: false,
  });

  const eventsQuery = useQuery({
    queryKey: ["panel-events", page, cursor, source, debouncedSearch],
    queryFn: () =>
      eventsApi.list({
        limit: 50,
        cursor,
        severity: "error",
        source: source === "all" ? undefined : source,
        q: debouncedSearch.trim() || undefined,
      }),
    staleTime: 0,
    refetchOnMount: true,
    refetchInterval: live ? LIST_REFRESH_MS : false,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: false,
  });

  const { status } = useRealtime("logs", (reason) => {
    if (isPassiveRealtimeReason(reason)) return;
    invalidateOnRealtimeEvent(queryClient, ["panel-events", "summary", 168], reason);
    invalidateOnRealtimeEvent(queryClient, ["panel-events", page, cursor, source, debouncedSearch], reason);
  }, undefined, live);

  const events = useMemo(() => eventsQuery.data?.items ?? [], [eventsQuery.data?.items]);
  const nextCursor = eventsQuery.data?.next_cursor ?? null;
  if (nextCursor != null) cursorMap.set(page + 1, nextCursor);

  function setFilters(next: { source?: string; search?: string }) {
    const { pathname, search: current, hash } = window.location;
    const updated = new URLSearchParams(current);
    if (next.source !== undefined) {
      if (SOURCE_ITEMS.some((item) => item.value === next.source)) updated.set("event_source", next.source);
      else updated.delete("event_source");
    }
    if (next.search !== undefined) {
      const value = eventSearchText(next.search);
      if (value) updated.set("event_q", value);
      else updated.delete("event_q");
    }
    const qs = updated.toString();
    const href = pathname + (qs ? `?${qs}` : "") + hash;
    if (href !== pathname + current + hash) window.history.replaceState(null, "", href);
  }

  return (
    <div className="space-y-4">
      <SupportReportPanel />

      {summaryQuery.isError ? (
        <ErrorState onRetry={() => void summaryQuery.refetch()} />
      ) : (
        <LogSummaryCards summary={summaryQuery.data} loading={summaryQuery.isLoading} />
      )}

      <Card className="enterprise-card overflow-hidden">
        <CardContent className="px-3 pt-4 sm:px-6 sm:pt-6">
          <div className="flex min-w-0 flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="relative min-w-0 w-full sm:max-w-md sm:flex-1">
              <Search className="pointer-events-none absolute start-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                className="ps-9"
                placeholder={t("logs.filters.searchPlaceholder")}
                value={search}
                onChange={(e) => setFilters({ search: e.target.value })}
                aria-label={t("logs.filters.searchPlaceholder")}
              />
            </div>
            <div className="flex shrink-0 flex-wrap items-center gap-2 sm:justify-end">
            <ListFiltersMenu
              activeCount={source !== "all" ? 1 : 0}
              ariaLabel={t("logs.filters.buttonAria")}
              buttonLabel={t("logs.filters.button")}
            >
            <DropdownMenuLabel className="text-xs font-medium text-muted-foreground">
              {t("logs.filters.source")}
            </DropdownMenuLabel>
            <DropdownMenuRadioGroup
              value={source}
              onValueChange={(value) => setFilters({ source: value })}
            >
              <DropdownMenuRadioItem value="all" onSelect={keepFiltersMenuOpen}>
                {t("logs.filters.sourceAll")}
              </DropdownMenuRadioItem>
              {SOURCE_ITEMS.map((item) => (
                <DropdownMenuRadioItem key={item.value} value={item.value} onSelect={keepFiltersMenuOpen}>
                  {t(item.labelKey)}
                </DropdownMenuRadioItem>
              ))}
            </DropdownMenuRadioGroup>
            {source !== "all" ? (
              <>
                <DropdownMenuSeparator />
                <DropdownMenuItem
                  className="justify-center text-muted-foreground"
                  onSelect={() => setFilters({ source: "all" })}
                >
                  {t("logs.filters.clear")}
                </DropdownMenuItem>
              </>
            ) : null}
          </ListFiltersMenu>
            <RealtimeIndicator status={status} />
            {canPurge ? (
              <ClearLogsButton
                target="panel_events"
                onCleared={() => {
                  cursorMap.clear();
                  setPage(1);
                  void queryClient.invalidateQueries({ queryKey: ["panel-events"] });
                }}
              />
            ) : null}
            <Button
              variant="outline"
              size="sm"
              className="shrink-0"
              onClick={async () => {
                try {
                  const [eventsResult, summaryResult] = await Promise.all([
                    eventsQuery.refetch(),
                    summaryQuery.refetch(),
                  ]);
                  if (
                    eventsResult.isError ||
                    eventsResult.error ||
                    summaryResult.isError ||
                    summaryResult.error
                  ) {
                    toast.error(t("common.somethingWrong"));
                    return;
                  }
                  toast.success(t("logs.eventsRefreshed"));
                } catch {
                  toast.error(t("common.somethingWrong"));
                }
              }}
            >
              <RefreshCw className="h-4 w-4" />
              <span className="sr-only sm:not-sr-only sm:inline">{t("common.refresh")}</span>
            </Button>
          </div>
          </div>
        </CardContent>
      </Card>

      <Card className="enterprise-card overflow-hidden">
        <CardContent className="overflow-hidden px-3 pt-4 sm:px-6 sm:pt-6">
          {eventsQuery.isError ? (
            <ErrorState onRetry={() => eventsQuery.refetch()} />
          ) : eventsQuery.isLoading ? (
            <div className="space-y-3">
              {Array.from({ length: 5 }).map((_, i) => (
                <Skeleton key={i} className="h-20 w-full rounded-[15px] shadow-[var(--apd-neo-user-row)]" />
              ))}
            </div>
          ) : events.length === 0 ? (
            <EmptyState
              icon={CircleAlert}
              title={t("logs.emptyEventsTitle")}
              description={t("logs.emptyEventsDesc")}
            />
          ) : (
            <ul className="space-y-2">
              {events.map((event, index) => (
                <EventRow key={event.id} event={event} defaultOpen={index === 0 && event.severity === "error"} />
              ))}
            </ul>
          )}

          {events.length > 0 || page > 1 ? (
            <div className="mt-4 flex flex-wrap justify-end gap-2 pt-2">
              <Button variant="outline" size="sm" disabled={page <= 1} onClick={() => setPage(page - 1)}>
                {t("common.previous")}
              </Button>
              <Button variant="outline" size="sm" disabled={!nextCursor} onClick={() => setPage(page + 1)}>
                {t("common.next")}
              </Button>
            </div>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}
