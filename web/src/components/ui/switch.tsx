import * as React from "react";
import * as SwitchPrimitive from "@radix-ui/react-switch";
import { cn } from "@/lib/utils";

export function Switch({ className, ...props }: React.ComponentProps<typeof SwitchPrimitive.Root>) {
  return (
    <SwitchPrimitive.Root
      className={cn(
        "peer group inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border transition-all duration-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50 border-[var(--check-bd)] bg-[var(--field)] data-[state=checked]:border-[color-mix(in_srgb,var(--neo-accent-override,var(--apd-neo-accent,var(--accent)))_35%,transparent)] data-[state=checked]:bg-[color-mix(in_srgb,var(--neo-accent-override,var(--apd-neo-accent,var(--accent)))_18%,var(--apd-neo-surface,var(--field)))]",
        className,
      )}
      {...props}
    >
      <SwitchPrimitive.Thumb
        className={cn(
          "pointer-events-none block h-4 w-4 rounded-full mx-px shadow-thumb transition-all duration-200 bg-[var(--check-bd)] data-[state=checked]:bg-[var(--neo-accent-override,var(--apd-neo-accent,var(--accent)))] data-[state=unchecked]:translate-x-0 ltr:data-[state=checked]:translate-x-4 rtl:data-[state=checked]:-translate-x-4",
        )}
      />
    </SwitchPrimitive.Root>
  );
}
