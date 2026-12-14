"use client";

import type { ReactNode } from "react";
import { cn } from "@/lib/utils";
import styles from "./unit-segment.module.css";

export function UnitSegment<T extends string>({
  value,
  onChange,
  options,
  ariaLabel,
}: {
  value: T;
  onChange: (value: T) => void;
  options: readonly { value: T; label: string }[];
  ariaLabel?: string;
}) {
  return (
    <div
      data-unit-segment
      role="radiogroup"
      aria-label={ariaLabel}
      className={cn("surface-field grid w-full shrink-0 grid-cols-2 gap-0.5 rounded-[11px] p-0.5 sm:w-[8.5rem]", styles.segment)}
    >
      {options.map((option) => {
        const selected = option.value === value;
        return (
          <button
            key={option.value}
            type="button"
            role="radio"
            aria-checked={selected}
            className={cn(
              "min-w-0 rounded-[8px] px-1 text-xs font-semibold tabular-nums touch-manipulation",
              styles.option,
              selected ? styles.selected : "text-muted-foreground hover:text-foreground",
            )}
            onClick={() => onChange(option.value)}
          >
            {option.label}
          </button>
        );
      })}
    </div>
  );
}

export function QuantityWithUnit({
  children,
  unit,
}: {
  children: ReactNode;
  unit: ReactNode;
}) {
  return (
    <div data-quantity-with-unit className="flex min-w-0 w-full flex-col gap-2 sm:flex-row sm:items-stretch" dir="ltr">
      <div className="min-w-0 flex-1">{children}</div>
      {unit}
    </div>
  );
}
