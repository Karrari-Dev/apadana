"use client";

import { cn } from "@/lib/utils";
import { useI18n } from "@/components/providers/i18n-provider";

export type PasswordStrength = "weak" | "medium" | "strong";

export function scorePasswordStrength(password: string): PasswordStrength {
  if (!password) return "weak";

  let score = 0;
  if (password.length >= 4) score += 1;
  if (password.length >= 8) score += 1;
  if (password.length >= 12) score += 1;
  if (/[A-Za-z]/.test(password) && /\d/.test(password)) score += 1;
  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score += 1;
  if (/[^A-Za-z0-9]/.test(password)) score += 1;

  if (score <= 2) return "weak";
  if (score <= 4) return "medium";
  return "strong";
}

const STRENGTH_META: Record<
  PasswordStrength,
  { label: string; value: number; barClass: string; warning?: string }
> = {
  weak: {
    label: "auth.passwordStrength.weak",
    value: 33,
    barClass: "bg-destructive/80",
    warning: "auth.passwordStrength.weakHint",
  },
  medium: {
    label: "auth.passwordStrength.medium",
    value: 66,
    barClass: "bg-warning/80",
    warning: "auth.passwordStrength.mediumHint",
  },
  strong: {
    label: "auth.passwordStrength.strong",
    value: 100,
    barClass: "bg-success/80",
  },
};

interface PasswordStrengthFieldProps {
  password: string;
  className?: string;
}

export function PasswordStrengthField({ password, className }: PasswordStrengthFieldProps) {
  const { t } = useI18n();
  if (!password) return null;

  const strength = scorePasswordStrength(password);
  const meta = STRENGTH_META[strength];

  return (
    <div className={cn("space-y-1.5", className)} aria-live="polite">
      <div className="flex items-center justify-between gap-2 text-xs">
        <span className="text-muted-foreground">{t("auth.passwordStrength.title")}</span>
        <span
          className={cn(
            "font-medium",
            strength === "weak" && "text-destructive",
            strength === "medium" && "text-warning",
            strength === "strong" && "text-success",
          )}
        >
          {t(meta.label)}
        </span>
      </div>
      <div className="relative h-1.5 w-full overflow-hidden rounded-full bg-muted">
        <div
          className={cn("h-full transition-all", meta.barClass)}
          style={{ width: `${meta.value}%` }}
        />
      </div>
      {meta.warning ? (
        <p className="text-xs text-muted-foreground">{t(meta.warning)}</p>
      ) : null}
    </div>
  );
}
