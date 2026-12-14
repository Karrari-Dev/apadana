"use client";

import { useId } from "react";
import { ChevronDown } from "lucide-react";
import { useI18n } from "@/components/providers/i18n-provider";
import { useResellerScope } from "@/hooks/use-reseller-scope";
import { formatDate, formatNumber } from "@/lib/i18n/format";
import { formatBytes } from "@/lib/utils";
import { kbpsToSpeed } from "@/lib/speed-units";
import styles from "./reseller-quota.module.css";

const DAY_MS = 86_400_000;

const BYTE_UNITS = ["byte", "kilobyte", "megabyte", "gigabyte", "terabyte"] as const;

function formatQuotaBytes(bytes: number, locale: "en" | "fa"): string {
  if (locale === "en") return formatBytes(bytes);
  const index = Math.min(BYTE_UNITS.length - 1, Math.max(0, Math.floor(Math.log10(Math.max(1, bytes)) / 3)));
  return new Intl.NumberFormat("fa-IR", {
    style: "unit", unit: BYTE_UNITS[index], unitDisplay: "long", maximumFractionDigits: index === 0 ? 0 : 2,
  }).format(bytes / 1000 ** index);
}

export function ResellerQuotaBanner() {
  const { t, locale } = useI18n();
  const { me: data } = useResellerScope({ refreshQuota: true });
  const titleId = useId();

  if (!data) return null;

  const number = (value: number) => formatNumber(value, locale);
  const bytes = (value: number) => formatQuotaBytes(value, locale);
  const pool = data.traffic_pool_bytes ?? 0;
  const poolLimited = pool > 0;
  const used = bytes(data.stats.usage_bytes);
  const poolLabel = poolLimited
    ? t("resellers.quotaPoolLimited", { used, pool: bytes(pool) })
    : t("resellers.quotaPoolUnlimited", { used });
  const usagePercent = poolLimited ? Math.max(0, Math.min(100, 100 * (data.stats.usage_bytes / pool))) : null;
  const expiry = data.expires_at ? Date.parse(data.expires_at) : NaN;
  const hasExpiry = Number.isFinite(expiry);
  const remainingMs = expiry - Date.now();
  const expired = data.expired || (hasExpiry && remainingMs <= 0);
  const days = Math.floor(remainingMs / DAY_MS);
  const expiryLabel = expired
    ? t("resellers.quotaExpiryEnded")
    : !hasExpiry
      ? t("common.unlimited")
      : days === 0
        ? t("resellers.quotaExpirySoon")
        : days === 1
          ? t("resellers.quotaExpiryOne")
          : t("resellers.quotaExpiryDays", {
            count: new Intl.NumberFormat(locale === "fa" ? "fa-IR" : "en-US").format(days),
          });
  const speed = kbpsToSpeed(data.speed_limit_kbps);
  const speedLabel = speed.value == null
    ? t("common.unlimited")
    : `${number(Math.round(speed.value * 100) / 100)} ${t(`units.${speed.unit}`)}`;

  return (
    <details className={styles.card} aria-labelledby={titleId} data-reseller-quota>
      <summary className={styles.trigger}>
        <span className={styles.title}>
          <span id={titleId}>{t("resellers.quotaTitle")}</span>
          <ChevronDown size={16} aria-hidden="true" />
        </span>
        <span className={styles.metrics}>
          <span className={styles.metric}>
            <span className={styles.label}>{t("resellers.quotaUsers")}</span>
            <span className={styles.value}>{data.max_users == null
              ? <>{number(data.stats.user_count)} / {t("common.unlimited")}</>
              : <bdi dir="ltr">{number(data.stats.user_count)}/{number(data.max_users)}</bdi>}
            </span>
          </span>
          <span className={styles.usage} data-quota-limit={data.stats.pool_exceeded || undefined}>
            <span className={styles.label}>{t("resellers.quotaTraffic")}</span>
            <span className={styles.value}>
              {poolLabel}
              {usagePercent == null ? <span className={styles.unlimitedTrack} aria-hidden="true" /> : (
                <progress max={100} value={usagePercent} aria-label={t("resellers.quotaTraffic")} aria-valuetext={poolLabel} />
              )}
            </span>
          </span>
        </span>
      </summary>
      <div className={styles.details}>
        <dl>
          <div data-quota-expired={expired || undefined}>
            <dt>{t("resellers.colExpiry")}</dt>
            <dd>{hasExpiry && data.expires_at
              ? <time dateTime={data.expires_at} title={formatDate(data.expires_at, locale)}>{expiryLabel}</time>
              : expiryLabel}</dd>
          </div>
          <div><dt>{t("resellers.colSpeed")}</dt><dd>{speedLabel}</dd></div>
        </dl>
      </div>
    </details>
  );
}
