import * as React from "react";
import { cn } from "@/lib/utils";
import styles from "./input.module.css";

export type InputProps = React.InputHTMLAttributes<HTMLInputElement>;

export const Input = React.forwardRef<HTMLInputElement, InputProps>(
  ({ className, type, ...props }, ref) => (
    <input
      type={type}
      className={cn(
        "liquid-field flex h-11 w-full min-w-0 px-[15px] py-2.5 text-base text-foreground placeholder:text-dim focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-50 sm:text-sm",
        styles.input,
        className,
      )}
      ref={ref}
      {...props}
    />
  ),
);
Input.displayName = "Input";
