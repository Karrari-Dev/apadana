"use client";

import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Copy, Download, FileText, Loader2 } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { useI18n } from "@/components/providers/i18n-provider";
import { useClipboard } from "@/hooks/use-clipboard";
import { eventsApi, nodesApi, systemApi, trafficApi } from "@/lib/api/endpoints";
import {
  REPORT_EVENT_LIMIT,
  REPORT_WINDOW_HOURS,
  buildSupportReport,
  downloadTextFile,
  reportWindowFromIso,
  supportReportFilename,
  type SupportSystemInfo,
} from "@/lib/logs/support-report";

export function SupportReportPanel() {
  const { t } = useI18n();
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const { copy } = useClipboard();

  const summaryQuery = useQuery({
    queryKey: ["panel-events", "summary", REPORT_WINDOW_HOURS],
    queryFn: () => eventsApi.summary(REPORT_WINDOW_HOURS),
    staleTime: 15_000,
  });

  async function loadReportEvents() {
    const from = reportWindowFromIso(REPORT_WINDOW_HOURS);
    const collected: Awaited<ReturnType<typeof eventsApi.list>>["items"] = [];
    let cursor: number | undefined;
    while (collected.length < REPORT_EVENT_LIMIT) {
      const page = await eventsApi.list({
        limit: Math.min(100, REPORT_EVENT_LIMIT - collected.length),
        cursor,
        from,
        severity: "error",
      });
      collected.push(...page.items);
      if (!page.next_cursor || page.items.length === 0) break;
      cursor = page.next_cursor;
    }
    return collected;
  }

  async function loadSystemInfo(): Promise<SupportSystemInfo> {
    const [host, nodes, traffic] = await Promise.all([
      systemApi.hostStatus({ fresh: true }).catch(() => undefined),
      nodesApi.list().catch(() => undefined),
      trafficApi.summary().catch(() => undefined),
    ]);
    return { host, nodes, userCount: traffic?.total_users };
  }

  async function buildReport() {
    const [events, summary, systemInfo] = await Promise.all([
      loadReportEvents(),
      summaryQuery.refetch().then((r) => r.data ?? summaryQuery.data),
      loadSystemInfo(),
    ]);
    const panelUrl =
      typeof window !== "undefined" ? `${window.location.origin}${window.location.pathname}` : undefined;
    return buildSupportReport({
      events,
      summary,
      panelUrl,
      note,
      windowHours: REPORT_WINDOW_HOURS,
      systemInfo,
    });
  }

  async function handleCopy() {
    setBusy(true);
    try {
      const report = await buildReport();
      await copy(report, t("logs.support.copied"));
    } catch {
      toast.error(t("logs.support.buildFailed"));
    } finally {
      setBusy(false);
    }
  }

  async function handleDownloadWeek() {
    setBusy(true);
    try {
      const report = await buildReport();
      downloadTextFile(supportReportFilename(REPORT_WINDOW_HOURS), report);
      toast.success(t("logs.support.downloaded"));
    } catch {
      toast.error(t("logs.support.buildFailed"));
    } finally {
      setBusy(false);
    }
  }

  const summary = summaryQuery.data;

  return (
    <Card className="enterprise-card">
      <CardContent className="space-y-4 p-4 sm:p-6">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between sm:gap-4">
          <div className="flex min-w-0 flex-1 items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-[13px] bg-[var(--apd-neo-surface)] text-[var(--panel-icon-accent)] shadow-[var(--apd-neo-control)]">
              <FileText className="h-5 w-5" aria-hidden />
            </div>
            <div className="min-w-0">
              <h2 className="text-sm font-semibold">{t("logs.support.title")}</h2>
              {summary ? (
                <div className="mt-2 flex flex-wrap gap-1.5">
                  <span className="inline-flex items-center rounded-[10px] bg-[var(--apd-neo-surface)] px-2 py-0.5 text-xs font-medium tabular-nums text-destructive shadow-[var(--apd-neo-control-inset)]">
                    {t("logs.support.errorsCount", { count: summary.error_count })}
                  </span>
                </div>
              ) : null}
            </div>
          </div>
          <div className="flex shrink-0 flex-row flex-wrap gap-2 sm:justify-end">
            <Button
              variant="default"
              size="sm"
              className="shrink-0"
              disabled={busy}
              onClick={() => void handleCopy()}
            >
              {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Copy className="h-4 w-4" />}
              {t("logs.support.copy")}
            </Button>
            <Button
              variant="outline"
              size="sm"
              className="shrink-0"
              disabled={busy}
              onClick={() => void handleDownloadWeek()}
            >
              {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Download className="h-4 w-4" />}
              {t("logs.support.download")}
            </Button>
          </div>
        </div>
        <div className="space-y-1">
          <Label htmlFor="support-note" className="text-xs text-muted-foreground">
            {t("logs.support.noteLabel")}
          </Label>
          <Textarea
            id="support-note"
            rows={2}
            placeholder={t("logs.support.notePlaceholder")}
            value={note}
            onChange={(e) => setNote(e.target.value)}
            className="resize-none text-sm"
          />
        </div>
      </CardContent>
    </Card>
  );
}
