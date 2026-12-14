"use client";

import { useI18n } from "@/components/providers/i18n-provider";
import { useDisplayTime } from "@/components/providers/display-time-provider";
import {
  formatInstant,
  fromZonedDateInputValue,
  fromZonedDatetimeLocalValue,
} from "@/lib/display-time";

export function DisplayTimePreview({
  value,
  dateOnly = false,
}: {
  value?: string | null;
  dateOnly?: boolean;
}) {
  const { t } = useI18n();
  const prefs = useDisplayTime();
  const raw = value?.trim() ?? "";
  const iso = dateOnly
    ? fromZonedDateInputValue(raw, prefs)
    : fromZonedDatetimeLocalValue(raw, prefs);
  if (!iso) return null;
  return (
    <p className="text-xs text-muted-foreground">
      {t("settings.dateTimeFieldPreview", {
        value: formatInstant(iso, {
          prefs,
          dateOnly,
          suffix: true,
          seconds: !dateOnly,
        }),
      })}
    </p>
  );
}
