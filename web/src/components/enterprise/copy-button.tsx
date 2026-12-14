"use client";

import { Check, Copy } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/components/providers/i18n-provider";
import { useClipboard } from "@/hooks/use-clipboard";
import { cn } from "@/lib/utils";

interface CopyButtonProps {
  value: string;
  label?: string;
  className?: string;
  variant?: "ghost" | "outline";
  size?: "sm" | "icon" | "default";
}

export function CopyButton({
  value,
  label,
  className,
  variant = "ghost",
  size = "icon",
}: CopyButtonProps) {
  const { t } = useI18n();
  const { copy, copied } = useClipboard();
  const copiedLabel = label ?? t("common.copied");

  return (
    <Button
      type="button"
      variant={variant}
      size={size === "icon" ? "icon" : size}
      className={cn("shrink-0", className)}
      onClick={() => void copy(value, copiedLabel)}
      aria-label={t("common.copy")}
    >
      {copied ? <Check className="h-4 w-4 text-success" /> : <Copy className="h-4 w-4" />}
      {size === "sm" && <span className="sr-only">{t("common.copy")}</span>}
    </Button>
  );
}
