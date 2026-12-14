"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { copyTextToClipboard } from "@/lib/copy-text";
import { toast } from "sonner";
import { useI18n } from "@/components/providers/i18n-provider";

const COPIED_RESET_MS = 2000;

export function useClipboard() {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  const resetTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(
    () => () => {
      if (resetTimer.current !== null) clearTimeout(resetTimer.current);
    },
    [],
  );

  const copy = useCallback(
    async (text: string, label?: string) => {
      try {
        await copyTextToClipboard(text);
        setCopied(true);
        toast.success(label ?? t("common.copied"));
        if (resetTimer.current !== null) clearTimeout(resetTimer.current);
        resetTimer.current = setTimeout(() => setCopied(false), COPIED_RESET_MS);
        return true;
      } catch {
        toast.error(t("common.copyFailed"));
        return false;
      }
    },
    [t],
  );

  return { copy, copied };
}
