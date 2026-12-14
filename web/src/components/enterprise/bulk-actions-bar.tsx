"use client";

import type { LucideIcon } from "lucide-react";
import { X } from "lucide-react";
import { useI18n } from "@/components/providers/i18n-provider";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

export interface BulkAction {
  id: string;
  label: string;
  icon: LucideIcon;
  onClick: () => void;
  destructive?: boolean;
  disabled?: boolean;
  comingSoon?: boolean;
}

interface BulkActionsBarProps {
  count: number;
  onClear: () => void;
  hint?: string;
  actions: BulkAction[];
  className?: string;
}

export function BulkActionsBar({ count, onClear, hint, actions, className }: BulkActionsBarProps) {
  const { t } = useI18n();
  if (count === 0) return null;

  return (
    <div
      data-bulk-actions-bar=""
      className={cn("pointer-events-none sticky bottom-3 z-30 mx-auto w-full max-w-3xl px-1", className)}
    >
      <div
        className={cn(
          "pointer-events-auto flex items-center gap-2 overflow-hidden rounded-full border border-[var(--field-bd)] bg-[var(--inner)] py-2 ps-3 pe-1.5 shadow-card",
        )}
      >
        <span className="shrink-0 text-sm font-medium" title={hint}>
          {t("common.itemsSelected", { count })}
        </span>
        <div className="h-4 w-px shrink-0 bg-border" aria-hidden />
        <div
          className="flex min-w-0 flex-1 items-center gap-2 overflow-x-auto overscroll-x-contain touch-pan-x [scrollbar-width:none] [-ms-overflow-style:none] [&::-webkit-scrollbar]:hidden"
          role="toolbar"
          aria-label={t("common.actions")}
        >
          {actions.map((action) => {
            const Icon = action.icon;
            return (
              <Button
                key={action.id}
                variant={action.destructive ? "destructive" : "outline"}
                size="sm"
                className="shrink-0"
                disabled={action.disabled || action.comingSoon}
                onClick={action.onClick}
                title={action.comingSoon ? "Coming soon" : action.label}
              >
                <Icon className="h-4 w-4" />
                {action.label}
                {action.comingSoon ? <span className="text-[10px] opacity-60">(soon)</span> : null}
              </Button>
            );
          })}
        </div>
        <Button
          variant="ghost"
          size="icon"
          className="shrink-0"
          onClick={onClear}
          aria-label={t("common.close")}
        >
          <X className="h-4 w-4" />
        </Button>
      </div>
    </div>
  );
}
