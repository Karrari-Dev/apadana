import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center gap-1.5 rounded-[8px] border px-[11px] py-[3px] text-[0.72rem] font-semibold transition-colors",
  {
    variants: {
      variant: {
        default:
          "status-badge border-[color-mix(in_srgb,var(--accent)_40%,transparent)] bg-[color-mix(in_srgb,var(--accent)_12%,transparent)] text-accent-text",
        secondary: "border-[var(--field-bd)] bg-[var(--field)] text-muted-foreground",
        success:
          "status-badge border-[color-mix(in_srgb,var(--success)_40%,transparent)] bg-[var(--success-surface)] text-[var(--success-surface-foreground)]",
        warning:
          "status-badge border-[color-mix(in_srgb,var(--warning)_40%,transparent)] bg-[var(--warning-surface)] text-[var(--warning-surface-foreground)]",
        destructive:
          "status-badge border-[color-mix(in_srgb,var(--destructive)_40%,transparent)] bg-[var(--destructive-surface)] text-[var(--destructive-surface-foreground)]",
        outline: "border-[var(--field-bd)] text-foreground",
        accent:
          "status-badge border-[color-mix(in_srgb,var(--accent)_40%,transparent)] bg-[color-mix(in_srgb,var(--accent)_12%,transparent)] text-accent-text",
        gold:
          "status-badge border-[color-mix(in_srgb,var(--accent)_40%,transparent)] bg-[color-mix(in_srgb,var(--accent)_12%,transparent)] text-accent-text",
        muted: "status-badge border-[color-mix(in_srgb,var(--muted-foreground)_30%,transparent)] bg-[color-mix(in_srgb,var(--muted-foreground)_14%,transparent)] text-muted-foreground",
      },
    },
    defaultVariants: { variant: "default" },
  },
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLDivElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <div className={cn(badgeVariants({ variant }), className)} {...props} />;
}
