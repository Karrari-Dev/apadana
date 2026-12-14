"use client";
import { Progress } from "@/components/ui/progress";
import { useI18n } from "@/components/providers/i18n-provider";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { cn, formatBytes } from "@/lib/utils";

interface UsageBarProps {
  usedBytes?: number | null;
  limitBytes?: number | null;
  className?: string;
  size?: "sm" | "md";
}

export function UsageBar({ usedBytes, limitBytes, className, size = "sm" }: UsageBarProps) {
  const { t } = useI18n();
  const used = usedBytes ?? 0;
  const hasUsage = usedBytes != null;
  const limit = limitBytes ?? null;
  const pct =
    hasUsage && limit && limit > 0 ? Math.min(100, (used / limit) * 100) : hasUsage && used > 0 ? 0 : 0;

  const overLimit = limit != null && limit > 0 && used > limit;

  const barTone =
    overLimit || pct >= 90 ? "[&>div]:bg-destructive" : pct >= 75 ? "[&>div]:bg-warning" : "[&>div]:bg-success";
  const textClass = size === "md" ? "text-sm" : "text-xs";
  const barClass = "h-[5px]";

  return (
    <div className={cn("min-w-0", className)}>
      <div className={`mb-1.5 flex min-w-0 items-start justify-between gap-2 ${textClass}`}>
        <span className={cn("min-w-0 break-words", overLimit ? "text-destructive" : "text-muted-foreground")}>
          {hasUsage ? formatBytes(used) : "—"}
          {limit ? ` / ${formatBytes(limit)}` : " / ∞"}
        </span>
        {limit != null && limit > 0 && (
          <span className={cn("shrink-0 tabular-nums", overLimit ? "text-destructive" : "text-muted-foreground")}>
            {hasUsage ? `${pct.toFixed(0)}%` : "—"}
          </span>
        )}
      </div>
      <Tooltip>
        <TooltipTrigger asChild>
          <div>
            <Progress
              value={limit && limit > 0 ? pct : used > 0 ? 100 : 0}
              className={`${barClass} ${barTone}`}
            />
          </div>
        </TooltipTrigger>
        <TooltipContent>
          {hasUsage
            ? `${formatBytes(used)} / ${limit ? formatBytes(limit) : "∞"}`
            : t("go.usageUnknown")}
        </TooltipContent>
      </Tooltip>
    </div>
  );
}
