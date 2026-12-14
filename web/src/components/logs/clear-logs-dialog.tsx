"use client";

import { useState } from "react";
import { Trash2 } from "lucide-react";
import { toast } from "sonner";
import { ApiError } from "@/lib/api/client";
import { auditApi, eventsApi } from "@/lib/api/endpoints";
import shellStyles from "@/components/layout/panel-shell.module.css";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { DialogSelect } from "@/components/ui/dropdown-select";
import { Label } from "@/components/ui/label";
import { useI18n } from "@/components/providers/i18n-provider";

export type LogPurgeTarget = "panel_events" | "audit_logs";

const PANEL_PURGE_VALUES = ["all", "error", "warn", "info", "older_30"] as const;
const AUDIT_PURGE_VALUES = ["all", "older_90", "older_30"] as const;

type PanelPurgeValue = (typeof PANEL_PURGE_VALUES)[number];
type AuditPurgeValue = (typeof AUDIT_PURGE_VALUES)[number];

export function ClearLogsDialog({
  target,
  open,
  onOpenChange,
  onCleared,
}: {
  target: LogPurgeTarget;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onCleared: () => void;
}) {
  const { t } = useI18n();
  const [panelScope, setPanelScope] = useState<PanelPurgeValue>("all");
  const [auditScope, setAuditScope] = useState<AuditPurgeValue>("all");
  const [submitting, setSubmitting] = useState(false);

  const title = target === "panel_events" ? t("logs.purge.eventsTitle") : t("logs.purge.auditTitle");
  const description =
    target === "panel_events" ? t("logs.purge.eventsDesc") : t("logs.purge.auditDesc");

  const panelOptions = PANEL_PURGE_VALUES.map((value) => ({
    value,
    label:
      value === "all"
        ? t("logs.purge.allDiagnostics")
        : value === "error"
          ? t("logs.purge.errorsOnly")
          : value === "warn"
            ? t("logs.purge.warningsOnly")
            : value === "info"
              ? t("logs.purge.infoOnly")
              : t("logs.purge.older30"),
  }));

  const auditOptions = AUDIT_PURGE_VALUES.map((value) => ({
    value,
    label:
      value === "all"
        ? t("logs.purge.allAudit")
        : value === "older_90"
          ? t("logs.purge.older90")
          : t("logs.purge.older30"),
  }));

  async function handleConfirm() {
    setSubmitting(true);
    try {
      if (target === "panel_events") {
        const payload =
          panelScope === "older_30"
            ? { older_than_days: 30 }
            : panelScope === "all"
              ? {}
              : { severity: panelScope };
        const result = await eventsApi.purge(payload);
        toast.success(t("logs.purge.eventsCleared", { count: result.deleted }));
      } else {
        const payload =
          auditScope === "all"
            ? {}
            : { older_than_days: auditScope === "older_90" ? 90 : 30 };
        const result = await auditApi.purge(payload);
        toast.success(t("logs.purge.auditCleared", { count: result.deleted }));
      }
      onCleared();
      onOpenChange(false);
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t("logs.purge.failed"));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className={`apd-neo-tokens ${shellStyles.dialog} max-w-md`}>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        <div className="space-y-2 py-2">
          <Label className="text-xs text-muted-foreground">{t("logs.purge.whatToRemove")}</Label>
          {target === "panel_events" ? (
            <DialogSelect
              aria-label={t("logs.purge.eventsAria")}
              value={panelScope}
              onValueChange={(v) => setPanelScope(v as PanelPurgeValue)}
              options={panelOptions}
            />
          ) : (
            <DialogSelect
              aria-label={t("logs.purge.auditAria")}
              value={auditScope}
              onValueChange={(v) => setAuditScope(v as AuditPurgeValue)}
              options={auditOptions}
            />
          )}
        </div>
        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)} disabled={submitting}>
            {t("common.cancel")}
          </Button>
          <Button type="button" variant="destructive" onClick={() => void handleConfirm()} disabled={submitting}>
            <Trash2 className="h-4 w-4" />
            {t("logs.purge.clear")}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}

export function ClearLogsButton({
  target,
  onCleared,
  disabled,
}: {
  target: LogPurgeTarget;
  onCleared: () => void;
  disabled?: boolean;
}) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);

  return (
    <>
      <Button
        type="button"
        variant="destructive"
        size="sm"
        className="shrink-0"
        disabled={disabled}
        onClick={() => setOpen(true)}
      >
        <Trash2 className="h-4 w-4" />
        {t("logs.purge.clear")}
      </Button>
      <ClearLogsDialog target={target} open={open} onOpenChange={setOpen} onCleared={onCleared} />
    </>
  );
}
