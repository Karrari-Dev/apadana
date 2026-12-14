"use client";

import { ListFilter } from "lucide-react";
import type { ReactNode } from "react";
import { useMenuTriggerModality } from "@/hooks/use-menu-trigger-modality";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { cn } from "@/lib/utils";

export function keepFiltersMenuOpen(event: Event) {
  event.preventDefault();
}

export function ListFiltersMenu({
  activeCount,
  ariaLabel,
  buttonLabel,
  children,
  align = "end",
  triggerClassName,
  contentClassName,
}: {
  activeCount: number;
  ariaLabel: string;
  buttonLabel: string;
  children: ReactNode;
  align?: "start" | "center" | "end";
  triggerClassName?: string;
  contentClassName?: string;
}) {
  const { pointerFocus, markPointerFocus } = useMenuTriggerModality();

  return (
    <DropdownMenu modal>
      <DropdownMenuTrigger asChild>
        <Button
          type="button"
          variant="outline"
          size="sm"
          data-list-filter-trigger=""
          data-menu-trigger=""
          data-menu-pointer-focus={pointerFocus || undefined}
          onPointerDownCapture={markPointerFocus}
          className={cn("relative shrink-0 gap-1.5 px-2.5 sm:px-3", triggerClassName)}
          aria-label={activeCount > 0 ? `${ariaLabel} (${activeCount})` : ariaLabel}
        >
          <ListFilter className="h-4 w-4" />
          <span className="hidden sm:inline">{buttonLabel}</span>
          {activeCount > 0 ? (
            <span
              aria-hidden="true"
              className={cn(
                "flex h-4 min-w-4 items-center justify-center rounded-full bg-accent px-1 text-[10px] font-semibold text-accent-foreground",
              )}
            >
              {activeCount}
            </span>
          ) : null}
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent
        data-menu-plain-focus=""
        onPointerDownCapture={markPointerFocus}
        onPointerDownOutside={markPointerFocus}
        align={align}
        collisionPadding={16}
        className={cn(
          "w-[min(18rem,calc(var(--app-layout-width)-1.5rem))] max-h-[min(24rem,calc(var(--app-height)-6rem-env(safe-area-inset-bottom,0px)))] overflow-y-auto overscroll-contain p-1.5",
          "[&_[role=menuitemcheckbox]]:min-h-10 [&_[role=menuitemradio]]:min-h-10",
          contentClassName,
        )}
      >
        {children}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
