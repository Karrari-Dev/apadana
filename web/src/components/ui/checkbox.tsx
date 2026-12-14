import * as React from "react";
import * as CheckboxPrimitive from "@radix-ui/react-checkbox";
import { Check, Minus } from "lucide-react";
import { cn } from "@/lib/utils";
import styles from "./checkbox.module.css";

export function CheckboxMark() {
  return (
    <span aria-hidden="true" className={styles.mark}>
      <Check data-checkbox-check strokeWidth={2.5} />
      <Minus data-checkbox-mixed strokeWidth={2.5} />
    </span>
  );
}

export function Checkbox({ className, ...props }: React.ComponentProps<typeof CheckboxPrimitive.Root>) {
  return (
    <CheckboxPrimitive.Root className={cn("peer", styles.checkbox, className)} {...props}>
      <CheckboxMark />
    </CheckboxPrimitive.Root>
  );
}
