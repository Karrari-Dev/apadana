"use client";

import { useEffect, useMemo, useRef, type RefObject } from "react";
import { useQuery } from "@tanstack/react-query";
import { Copy, RefreshCw } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { useI18n } from "@/components/providers/i18n-provider";
import { systemApi } from "@/lib/api/endpoints";
import { ApiError } from "@/lib/api/client";
import { copyTextToClipboard } from "@/lib/copy-text";
import shellStyles from "@/components/layout/panel-shell.module.css";

function journalMessageLabel(
  t: (key: string) => string,
  code: string | null | undefined,
): string {
  if (!code) return t("dashboard.server.journalEmpty");
  if (code === "not_installed") return t("dashboard.server.journalNotInstalled");
  if (code === "journal_empty") return t("dashboard.server.journalEmpty");
  if (code === "journal_timeout") return t("dashboard.server.journalTimeout");
  if (code === "journal_unavailable") return t("dashboard.server.journalUnavailable");
  return code;
}

export function ServiceJournalDialog({
  serviceId,
  serviceLabel,
  open,
  onOpenChange,
  returnFocusRef,
}: {
  serviceId: string | null;
  serviceLabel: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  returnFocusRef?: RefObject<HTMLElement | null>;
}) {
  const { t } = useI18n();
  const scrollerRef = useRef<HTMLDivElement | null>(null);
  const journalQuery = useQuery({
    queryKey: ["system", "journal", serviceId],
    queryFn: () => systemApi.serviceJournal(serviceId!, 200),
    enabled: open && !!serviceId,
    staleTime: 0,
    refetchOnWindowFocus: false,
    retry: 1,
  });

  const body = journalQuery.data;
  const bodyLines = body?.lines;
  const lines = useMemo(() => bodyLines ?? [], [bodyLines]);
  const emptyMessage = journalMessageLabel(t, body?.message);
  const errorMessage =
    journalQuery.error instanceof ApiError
      ? journalQuery.error.status === 429
        ? t("dashboard.server.journalRateLimited")
        : journalQuery.error.message
      : journalQuery.isError
        ? t("dashboard.server.journalLoadFailed")
        : null;

  useEffect(() => {
    if (!open || lines.length === 0) return;
    const node = scrollerRef.current;
    if (!node) return;
    node.scrollTop = node.scrollHeight;
  }, [open, lines]);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent data-service-journal-dialog className={`apd-neo-tokens ${shellStyles.dialog} max-w-2xl`} onCloseAutoFocus={(event) => {
        if (returnFocusRef?.current?.isConnected) {
          event.preventDefault();
          returnFocusRef.current.focus();
        }
      }}>
        <DialogHeader>
          <DialogTitle>{t("dashboard.server.journalTitle", { label: serviceLabel })}</DialogTitle>
        </DialogHeader>
        <div
          ref={scrollerRef}
          data-panel-readonly-field
          dir="ltr"
          className="surface-field max-h-[50vh] overflow-auto rounded-xl p-4 font-mono text-[11px] leading-relaxed text-foreground"
        >
          {journalQuery.isLoading ? (
            <p className="text-muted-foreground">{t("dashboard.server.journalLoading")}</p>
          ) : errorMessage ? (
            <p className="text-destructive">{errorMessage}</p>
          ) : lines.length === 0 ? (
            <p className="text-muted-foreground">{emptyMessage}</p>
          ) : (
            <pre className="whitespace-pre-wrap break-all">{lines.join("\n")}</pre>
          )}
        </div>
        <div className="flex flex-wrap justify-end gap-3">
          <Button
            data-overview-action
            type="button"
            variant="outline"
            size="sm"
            disabled={!serviceId || journalQuery.isFetching}
            onClick={() => void journalQuery.refetch()}
          >
            <RefreshCw className={`me-1.5 h-3.5 w-3.5 ${journalQuery.isFetching ? "animate-spin" : ""}`} />
            {t("dashboard.server.journalRefresh")}
          </Button>
          <Button
            data-overview-action
            type="button"
            variant="outline"
            size="sm"
            disabled={lines.length === 0}
            onClick={async () => {
              try {
                await copyTextToClipboard(lines.join("\n"));
                toast.success(t("dashboard.server.journalCopied"));
              } catch {
                toast.error(t("dashboard.server.journalLoadFailed"));
              }
            }}
          >
            <Copy className="me-1.5 h-3.5 w-3.5" />
            {t("dashboard.server.journalCopy")}
          </Button>
          <Button data-overview-action type="button" size="sm" onClick={() => onOpenChange(false)}>
            {t("dashboard.server.journalClose")}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
