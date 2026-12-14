"use client";

import { useEffect, useMemo, useRef } from "react";
import { useQuery } from "@tanstack/react-query";
import { Copy, RefreshCw } from "lucide-react";
import { toast } from "sonner";
import { ApiError } from "@/lib/api/client";
import { ErrorState } from "@/components/enterprise/error-state";
import { useI18n } from "@/components/providers/i18n-provider";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Skeleton } from "@/components/ui/skeleton";
import { nodesApi } from "@/lib/api/endpoints";
import { protocolLabel } from "@/lib/protocol-labels";
import type { NodeProtocolId } from "@/lib/node-protocol-status";
import type { Node } from "@/types/api";
import { nodeDisplayName } from "@/lib/node-utils";
import { copyTextToClipboard } from "@/lib/copy-text";
import shellStyles from "@/components/layout/panel-shell.module.css";

export function NodeProtocolLogDialog({
  node,
  protocol,
  open,
  onOpenChange,
}: {
  node: Node | null;
  protocol: NodeProtocolId | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const { t } = useI18n();
  const scrollRef = useRef<HTMLDivElement>(null);

  const journalQuery = useQuery({
    queryKey: ["nodes", node?.id, "protocol-journal", protocol],
    queryFn: () => nodesApi.protocolJournal(node!.id, protocol!),
    enabled: open && node != null && protocol != null,
    refetchInterval: open ? 4000 : false,
    refetchOnWindowFocus: false,
  });

  const dataLines = journalQuery.data?.lines;
  const lines = useMemo(() => dataLines ?? [], [dataLines]);

  useEffect(() => {
    if (!open || lines.length === 0) return;
    const el = scrollRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [lines, open]);

  const title =
    node && protocol
      ? `${protocolLabel(protocol)} — ${nodeDisplayName(node)}`
      : t("nodes.protocolLog.title");

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className={`apd-neo-tokens ${shellStyles.dialog} max-w-3xl`}>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
        </DialogHeader>
        {journalQuery.data?.unit ? (
          <p className="font-mono text-xs text-muted-foreground" dir="ltr">{journalQuery.data.unit}</p>
        ) : null}
        {journalQuery.isLoading ? (
          <Skeleton className="h-64 w-full rounded-xl" />
        ) : journalQuery.isError ? (
          <ErrorState
            message={
              journalQuery.error instanceof ApiError
                ? journalQuery.error.message
                : t("nodes.protocolLog.loadError")
            }
            onRetry={() => void journalQuery.refetch()}
          />
        ) : (
          <div
            ref={scrollRef}
            data-panel-readonly-field
            dir="ltr"
            className="surface-field max-h-[60vh] min-h-[240px] overflow-auto rounded-xl p-4 font-mono text-[12px] leading-relaxed text-foreground"
          >
            {lines.length === 0 ? (
              <p className="text-muted-foreground">{t("nodes.protocolLog.noLines")}</p>
            ) : (
              <pre className="whitespace-pre-wrap break-all">{lines.join("\n")}</pre>
            )}
          </div>
        )}
        <div className="flex flex-wrap justify-end gap-3">
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={journalQuery.isFetching}
            onClick={() => void journalQuery.refetch()}
          >
            <RefreshCw className={`me-1.5 h-3.5 w-3.5 ${journalQuery.isFetching ? "animate-spin" : ""}`} />
            {t("nodes.protocolLog.refresh")}
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={lines.length === 0}
            onClick={async () => {
              try {
                await copyTextToClipboard(lines.join("\n"));
                toast.success(t("nodes.protocolLog.copied"));
              } catch {
                toast.error(t("nodes.protocolLog.loadError"));
              }
            }}
          >
            <Copy className="me-1.5 h-3.5 w-3.5" />
            {t("nodes.protocolLog.copy")}
          </Button>
          <Button type="button" size="sm" onClick={() => onOpenChange(false)}>
            {t("nodes.protocolLog.close")}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
