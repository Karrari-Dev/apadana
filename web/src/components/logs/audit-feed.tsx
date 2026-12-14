"use client";

import { useEffect, useMemo, useRef } from "react";
import { useQuery } from "@tanstack/react-query";
import { FileText, RefreshCw } from "lucide-react";
import { toast } from "sonner";
import { EmptyState } from "@/components/enterprise/empty-state";
import { ErrorState } from "@/components/enterprise/error-state";
import { TableSkeleton } from "@/components/enterprise/table-skeleton";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ClearLogsButton } from "@/components/logs/clear-logs-dialog";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { useUrlFilters } from "@/hooks/use-url-filters";
import { keepFiltersMenuOpen, ListFiltersMenu } from "@/components/ui/list-filters-menu";
import {
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
} from "@/components/ui/dropdown-menu";
import { auditApi } from "@/lib/api/endpoints";
import { canPurgeLogs } from "@/lib/permissions";
import { AUDIT_ACTION_FILTERS, translateAuditAction, translateTargetType } from "@/lib/logs/labels";
import { formatDate, localDateInputToIsoRange } from "@/lib/utils";
import type { AuditLogEntry } from "@/types/api";

const DEFAULTS = {
  action: "all",
  actor: "",
  target: "",
  from: "",
  to: "",
  page: "1",
};

function actionVariant(action: string): "success" | "default" | "destructive" | "warning" {
  const a = action.toLowerCase();
  if ((a.includes("create") || a.includes("enable") || a.includes("login")) && !a.includes("failed")) {
    return "success";
  }
  if (a.includes("delete") || a.includes("disable") || a.includes("remove") || a.includes("failed")) {
    return "destructive";
  }
  if (a.includes("security") || a.includes("auth") || a.includes("limit")) return "warning";
  return "default";
}

function metadataPreview(metadata: Record<string, unknown>): string | null {
  const keys = Object.keys(metadata);
  if (keys.length === 0) return null;
  return JSON.stringify(metadata);
}

function AuditRow({ log }: { log: AuditLogEntry }) {
  const { t } = useI18n();
  const meta = metadataPreview(log.metadata);
  const actor =
    log.actor_username ??
    (log.actor_user_id != null ? t("logs.actorAdmin", { id: log.actor_user_id }) : t("logs.actorSystem"));
  const targetLabel = translateTargetType(log.target_type, t);

  return (
    <tr className="bg-[var(--apd-neo-surface)] align-top shadow-[var(--apd-neo-user-row)] [&>td:first-child]:rounded-s-[15px] [&>td:first-child]:ps-3 [&>td:last-child]:rounded-e-[15px]">
      <td className="py-3 pe-3 whitespace-nowrap">{formatDate(log.created_at)}</td>
      <td className="py-3 pe-3">
        <Badge variant={actionVariant(log.action)} className="text-[10px]">
          {translateAuditAction(log.action, t)}
        </Badge>
        <p className="mt-1 font-mono text-[10px] text-muted-foreground">{log.action}</p>
      </td>
      <td className="py-3 pe-3">
        <div className="space-y-1">
          <p>
            {targetLabel}
            {log.target_id ? ` #${log.target_id}` : ""}
          </p>
          {meta && (
            <pre className="max-w-md overflow-auto rounded-[12px] bg-[var(--apd-neo-surface)] p-2 font-mono text-[10px] whitespace-pre-wrap break-all shadow-[var(--apd-neo-field-inset)]">
              {meta}
            </pre>
          )}
        </div>
      </td>
      <td className="py-3 pe-3">{actor}</td>
      <td className="py-3 pe-3 font-mono text-xs">{log.ip_address ?? "—"}</td>
    </tr>
  );
}

export function AuditFeedPanel() {
  const { t } = useI18n();
  const { filters, setFilters: setUrlFilters } = useUrlFilters(DEFAULTS);
  const canPurge = canPurgeLogs(useAdminSession()?.permissions);
  const cursorMap = useRef<Map<number, number | undefined>>(new Map([[1, undefined]]));
  const requestedPage = Math.max(1, Number(filters.page || "1"));
  const page = cursorMap.current.has(requestedPage) ? requestedPage : 1;
  const cursor = cursorMap.current.get(page);

  useEffect(() => {
    if (requestedPage !== page) {
      setUrlFilters({ page: String(page) }, { replace: true });
    }
  }, [requestedPage, page, setUrlFilters]);
  const knownAction = (AUDIT_ACTION_FILTERS as readonly string[]).includes(filters.action)
    ? filters.action
    : "all";

  function setFilters(updates: Partial<typeof DEFAULTS>) {
    const pageOnly = "page" in updates && Object.keys(updates).length === 1;
    if (!pageOnly) {
      cursorMap.current = new Map([[1, undefined]]);
    }
    setUrlFilters(updates);
  }

  const auditQuery = useQuery({
    queryKey: ["audit-logs", page, cursor, filters],
    queryFn: () =>
      auditApi.list({
        limit: 50,
        cursor,
        action: knownAction === "all" ? undefined : knownAction,
        actor: (() => {
          const actorId = Number(filters.actor);
          return Number.isFinite(actorId) && actorId >= 1 ? actorId : undefined;
        })(),
        target_id: filters.target || undefined,
        from: localDateInputToIsoRange(filters.from, false),
        to: localDateInputToIsoRange(filters.to, true),
      }),
    staleTime: 0,
    refetchOnMount: true,
    refetchOnWindowFocus: false,
  });

  const logs = useMemo(() => auditQuery.data?.items ?? [], [auditQuery.data?.items]);
  const nextCursor = auditQuery.data?.next_cursor ?? null;
  if (nextCursor != null) cursorMap.current.set(page + 1, nextCursor);

  return (
    <div className="space-y-4">
      <Card className="enterprise-card overflow-hidden">
        <CardContent className="flex min-w-0 flex-col gap-3 px-3 pt-4 sm:px-6 sm:pt-6">
          <div className="grid min-w-0 gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <div className="space-y-1">
              <Label className="text-xs text-muted-foreground">{t("logs.filters.targetId")}</Label>
              <Input
                placeholder={t("logs.filters.targetIdPlaceholder")}
                value={filters.target}
                onChange={(e) => setFilters({ target: e.target.value, page: "1" })}
              />
            </div>
            <div className="space-y-1">
              <Label className="text-xs text-muted-foreground">{t("logs.filters.actorId")}</Label>
              <Input
                placeholder={t("logs.filters.actorIdPlaceholder")}
                value={filters.actor}
                onChange={(e) => setFilters({ actor: e.target.value, page: "1" })}
              />
            </div>
            <div className="space-y-1">
              <Label className="text-xs text-muted-foreground">{t("logs.filters.from")}</Label>
              <Input
                type="date"
                value={filters.from}
                onChange={(e) => setFilters({ from: e.target.value, page: "1" })}
              />
            </div>
            <div className="space-y-1">
              <Label className="text-xs text-muted-foreground">{t("logs.filters.to")}</Label>
              <Input
                type="date"
                value={filters.to}
                onChange={(e) => setFilters({ to: e.target.value, page: "1" })}
              />
            </div>
          </div>
          <div className="flex min-w-0 flex-wrap items-center justify-end gap-2">
          <ListFiltersMenu
            activeCount={knownAction !== "all" ? 1 : 0}
            ariaLabel={t("logs.filters.buttonAria")}
            buttonLabel={t("logs.filters.button")}
          >
            <DropdownMenuLabel className="text-xs font-medium text-muted-foreground">
              {t("logs.filters.action")}
            </DropdownMenuLabel>
            <DropdownMenuRadioGroup
              value={knownAction}
              onValueChange={(value) => setFilters({ action: value, page: "1" })}
            >
              {[{ value: "all" as const }, ...AUDIT_ACTION_FILTERS.map((value) => ({ value }))].map((option) => (
                <DropdownMenuRadioItem
                  key={option.value}
                  value={option.value}
                  onSelect={keepFiltersMenuOpen}
                >
                  {option.value === "all" ? t("logs.filters.actionAll") : translateAuditAction(option.value, t)}
                </DropdownMenuRadioItem>
              ))}
            </DropdownMenuRadioGroup>
            {knownAction !== "all" ? (
              <>
                <DropdownMenuSeparator />
                <DropdownMenuItem
                  className="justify-center text-muted-foreground"
                  onSelect={() => setFilters({ action: "all", page: "1" })}
                >
                  {t("logs.filters.clear")}
                </DropdownMenuItem>
              </>
            ) : null}
          </ListFiltersMenu>
            {canPurge ? (
              <ClearLogsButton
                target="audit_logs"
                onCleared={() => {
                  cursorMap.current = new Map([[1, undefined]]);
                  setFilters({ page: "1" });
                  void auditQuery.refetch();
                }}
              />
            ) : null}
            <Button
              variant="outline"
              size="sm"
              className="shrink-0"
              onClick={() => {
                void auditQuery.refetch();
                toast.success(t("logs.auditRefreshed"));
              }}
            >
              <RefreshCw className="h-4 w-4" />
              <span className="sr-only sm:not-sr-only sm:inline">{t("common.refresh")}</span>
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card className="enterprise-card overflow-hidden">
        <CardContent className="overflow-hidden px-3 pt-4 sm:px-6 sm:pt-6">
          {auditQuery.isError ? (
            <ErrorState onRetry={() => auditQuery.refetch()} />
          ) : auditQuery.isLoading ? (
            <TableSkeleton rows={8} cols={5} />
          ) : logs.length === 0 ? (
            <EmptyState icon={FileText} title={t("logs.emptyAuditTitle")} description={t("logs.emptyAuditDesc")} />
          ) : (
            <div className="table-scroll">
              <p className="mb-2 text-[11px] text-muted-foreground md:hidden">{t("common.swipeHint")}</p>
              <table className="w-full min-w-[52rem] border-separate border-spacing-y-2 text-sm">
                <thead>
                  <tr className="text-start text-muted-foreground">
                    <th scope="col" className="pb-3 pe-3 ps-3">
                      {t("logs.colTime")}
                    </th>
                    <th scope="col" className="pb-3 pe-3">
                      {t("logs.colAction")}
                    </th>
                    <th scope="col" className="pb-3 pe-3">
                      {t("logs.colTarget")}
                    </th>
                    <th scope="col" className="pb-3 pe-3">
                      {t("logs.colActor")}
                    </th>
                    <th scope="col" className="pb-3 pe-3">
                      {t("logs.colIp")}
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {logs.map((log) => (
                    <AuditRow key={log.id} log={log} />
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {logs.length > 0 || page > 1 ? (
            <div className="mt-4 flex flex-wrap justify-end gap-2 pt-2">
              <Button
                variant="outline"
                size="sm"
                disabled={page <= 1}
                onClick={() => setFilters({ page: String(page - 1) })}
              >
                {t("common.previous")}
              </Button>
              <Button
                variant="outline"
                size="sm"
                disabled={!nextCursor}
                onClick={() => setFilters({ page: String(page + 1) })}
              >
                {t("common.next")}
              </Button>
            </div>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}
