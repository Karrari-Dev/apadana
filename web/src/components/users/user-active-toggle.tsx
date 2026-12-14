"use client";

import { useI18n } from "@/components/providers/i18n-provider";
import { cn } from "@/lib/utils";

interface UserActiveToggleProps {
  active: boolean;
  disabled?: boolean;
  onToggle: (next: boolean) => void;
  className?: string;
}

export function UserActiveToggle({ active, disabled, onToggle, className }: UserActiveToggleProps) {
  const { t } = useI18n();
  return (
    <button
      type="button"
      role="switch"
      aria-checked={active}
      aria-label={active ? t("users.toggle.disableAccount") : t("users.toggle.enableAccount")}
      disabled={disabled}
      onClick={() => onToggle(!active)}
      className={cn(
        "relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-all duration-200",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2",
        "disabled:cursor-not-allowed disabled:opacity-50",
        active
          ? "border-success/35 bg-success/15"
          : "border-[var(--check-bd)] bg-[var(--field)]",
        className,
      )}
    >
      <span
        className={cn(
          "pointer-events-none absolute top-0.5 h-4 w-4 rounded-full shadow-thumb transition-all duration-200",
          active
            ? "left-[calc(100%-1.125rem)] bg-success"
            : "left-0.5 bg-[var(--check-bd)]",
        )}
      />
    </button>
  );
}
