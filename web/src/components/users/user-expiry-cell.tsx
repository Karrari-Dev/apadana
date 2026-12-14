"use client";

import { useI18n } from "@/components/providers/i18n-provider";
import { cn } from "@/lib/utils";
import {
  EXPIRY_DAY_MS,
  formatUserExpiry,
  remainingExpiryMs,
  userExpiryAbsoluteLabel,
  type UserExpiryFields,
} from "@/lib/user-expiry";

export function UserExpiryCell({
  user,
  now,
  className,
}: {
  user: UserExpiryFields;
  now?: number;
  className?: string;
}) {
  const { t } = useI18n();
  const label = formatUserExpiry(user, t, now);
  const absolute = userExpiryAbsoluteLabel(user);
  const hint = absolute && absolute !== label ? `${label} · ${absolute}` : (absolute ?? label);
  const ms = remainingExpiryMs(user, now);
  const expired = ms != null && ms <= 0;
  const urgent = ms != null && ms > 0 && ms < EXPIRY_DAY_MS;
  return (
    <span
      className={cn(
        "inline-block tabular-nums",
        !user.expiry_on_first_connect && "whitespace-nowrap",
        expired && "text-destructive",
        urgent && "text-warning",
        className,
      )}
      title={hint}
      aria-label={hint}
    >
      {label}
    </span>
  );
}
