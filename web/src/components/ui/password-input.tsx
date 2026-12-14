"use client";

import * as React from "react";
import { Eye, EyeOff } from "lucide-react";
import { useI18n } from "@/components/providers/i18n-provider";
import { Input, type InputProps } from "@/components/ui/input";

export type PasswordInputProps = Omit<InputProps, "type"> & { type?: "password" };

export const PasswordInput = React.forwardRef<HTMLInputElement, PasswordInputProps>(
  ({ id, disabled, style, ...props }, ref) => {
    const { t } = useI18n();
    const generatedId = React.useId();
    const inputId = id ?? `password-${generatedId}`;
    const [visible, setVisible] = React.useState(false);
    const revealed = visible && !disabled;

    React.useEffect(() => {
      if (disabled) setVisible(false);
    }, [disabled]);

    return (
      <div className="relative flex w-full min-w-0" data-password-field>
        <Input
          {...props}
          id={inputId}
          type={revealed ? "text" : "password"}
          disabled={disabled}
          style={{ paddingInlineEnd: "2.75rem", ...style }}
          ref={ref}
        />
        <button
          type="button"
          data-password-visibility-toggle
          className="absolute inset-y-0 end-0 inline-flex w-11 items-center justify-center rounded-e-[12px] text-muted-foreground hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring disabled:cursor-not-allowed disabled:opacity-50"
          aria-label={t(revealed ? "common.hideSensitiveValue" : "common.showSensitiveValue")}
          aria-pressed={revealed}
          aria-controls={inputId}
          disabled={disabled}
          onPointerDown={(event) => {
            if (event.pointerType === "mouse") event.preventDefault();
          }}
          onClick={() => setVisible((current) => !current)}
        >
          {revealed ? <EyeOff className="h-4 w-4" aria-hidden="true" /> : <Eye className="h-4 w-4" aria-hidden="true" />}
        </button>
      </div>
    );
  },
);
PasswordInput.displayName = "PasswordInput";
