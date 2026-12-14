import type { Locale } from "@/lib/i18n";
import {
  formatInstant,
  parseUtcInstant,
} from "@/lib/display-time";
import { formatBytes } from "@/lib/utils";

export { parseUtcInstant };

type SubTranslate = (key: string, vars?: Record<string, string | number>) => string;

function parseUtcLabel(label: string): Date | null {
  const date = parseUtcInstant(label);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function formatLastOnline(
  value: string | null | undefined,
  locale: Locale,
  t: SubTranslate,
  isOnline = false,
): string {
  if (isOnline) return t("subscription.onlineNow");
  if (value) return formatInstant(value, { locale });
  return t("subscription.neverConnected");
}

export function formatConnectedSince(
  value: string | null | undefined,
  fallback: string | null | undefined,
  locale: Locale,
  t: SubTranslate,
): string {
  if (value) return formatInstant(value, { locale, seconds: true });
  if (fallback) {
    const parsed = parseUtcLabel(fallback);
    if (parsed) return formatInstant(parsed.toISOString(), { locale, seconds: true });
  }
  return t("subscription.justConnected");
}

export function formatTrafficBreakdown(
  rxBytes: number,
  txBytes: number,
  usedBytes: number,
  limitBytes: number | null | undefined,
  t: SubTranslate,
): { download: string; upload: string; totalLine: string } {
  const download = formatBytes(rxBytes);
  const upload = formatBytes(txBytes);
  const total = formatBytes(usedBytes);
  const limit = limitBytes != null && limitBytes > 0 ? formatBytes(limitBytes) : null;
  const totalLine = limit ? `${total} / ${limit}` : `${total} · ${t("subscription.unlimited")}`;
  return { download, upload, totalLine };
}

export function formatExpirySummary(
  expiryAt: string | null | undefined,
  daysLeft: number | null | undefined,
  locale: Locale,
  t: SubTranslate,
  status?: string,
): string {
  if (!expiryAt) {
    if (status === "pending") return t("subscription.startsOnFirstConnection");
    return t("subscription.noExpiry");
  }

  const end = parseUtcInstant(expiryAt);
  if (Number.isNaN(end.getTime())) {
    if (status === "pending") return t("subscription.startsOnFirstConnection");
    return t("subscription.noExpiry");
  }

  const when = formatInstant(end, { locale });
  const remaining =
    daysLeft !== null && daysLeft !== undefined
      ? daysLeft
      : Math.ceil((end.getTime() - Date.now()) / 86_400_000);

  if (remaining <= 0) {
    return t("subscription.expiredOn", { when });
  }
  return t("subscription.daysLeft", { count: remaining, when });
}
