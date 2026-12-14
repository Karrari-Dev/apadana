import type { HTMLAttributes } from "react";
import { cn } from "@/lib/utils";

export type StatusDotVariant = "success" | "warning" | "danger" | "muted" | "info";

const colors: Record<StatusDotVariant, string> = {
  success: "bg-success",
  warning: "bg-warning",
  danger: "bg-destructive",
  muted: "bg-[var(--check-bd)]",
  info: "bg-info",
};

export function StatusDot({
  variant = "muted",
  pulse = false,
  pulseClassName,
  className,
  ...rest
}: {
  variant?: StatusDotVariant;
  pulse?: boolean;
  pulseClassName?: string;
} & HTMLAttributes<HTMLSpanElement>) {
  return (
    <span className={cn("relative inline-flex h-2 w-2 shrink-0", className)} {...rest}>
      {pulse ? (
        <span
          className={cn(
            "absolute inline-flex h-full w-full animate-ping rounded-full",
            pulseClassName ?? "opacity-40",
            colors[variant],
          )}
        />
      ) : null}
      <span className={cn("relative inline-flex h-2 w-2 rounded-full", colors[variant])} />
    </span>
  );
}
