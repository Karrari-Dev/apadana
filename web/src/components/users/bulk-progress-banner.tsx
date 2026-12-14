"use client";

import { useI18n } from "@/components/providers/i18n-provider";
import { Progress } from "@/components/ui/progress";
import { bulkProgressPercent, type BulkProgressState } from "@/lib/bulk-chunks";

type BulkProgressBannerProps = {
  progress: BulkProgressState;
};

export function BulkProgressBanner({ progress }: BulkProgressBannerProps) {
  const { t } = useI18n();
  if (progress.indeterminate) {
    return (
      <div className="space-y-2 rounded-lg border border-border bg-muted/40 p-3">
        <p className="text-sm text-foreground">{progress.label}</p>
        <p className="text-xs text-muted-foreground">{t("users.bulkDialog.waitHint")}</p>
      </div>
    );
  }
  const total = Math.max(progress.total, 1);
  const done = Math.min(progress.done, total);
  const pct = bulkProgressPercent({ ...progress, total, done });
  return (
    <div className="space-y-2 rounded-lg border border-border bg-muted/40 p-3">
      <div className="flex items-center justify-between text-sm">
        <span className="text-muted-foreground">{progress.label}</span>
        <span className="font-medium tabular-nums text-foreground">
          {done}/{total}
        </span>
      </div>
      <Progress value={pct} aria-label={progress.label} />
      <p className="text-xs text-muted-foreground">{t("users.bulkDialog.waitHint")}</p>
    </div>
  );
}
