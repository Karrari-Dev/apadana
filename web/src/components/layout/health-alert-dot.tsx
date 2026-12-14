"use client";

import { StatusDot } from "@/components/enterprise/status-dot";
import { healthAlertDotVariant, type HealthAlertLevel } from "@/lib/system-health-alert";

export function HealthAlertDot({
  level,
  pulse,
  className,
}: {
  level: HealthAlertLevel;
  pulse?: boolean;
  className?: string;
}) {
  const variant = healthAlertDotVariant(level);
  if (!variant) return null;
  return (
    <StatusDot
      variant={variant}
      pulse={pulse}
      pulseClassName="opacity-75"
      className={className}
      aria-hidden
    />
  );
}
