"use client";

import { useI18n } from "@/components/providers/i18n-provider";
import type { GoUsersStats } from "@/lib/api/go-users";
import { formatNumber } from "@/lib/i18n/format";
import styles from "./go-users-stats-strip.module.css";

const statsItems = [
  ["total", "users.statsTotal"],
  ["active", "common.active"],
  ["online", "common.online"],
  ["expired", "users.statsExpired"],
] as const;

export function GoUsersStatsStrip({ stats }: { stats?: GoUsersStats }) {
  const { t, locale } = useI18n();
  return (
    <div role="group" aria-label={t("users.statsLabel")} className={styles.strip} data-users-stat-strip>
      {statsItems.map(([id, label]) => {
        const value = stats?.[id];
        return (
          <span key={id} className={styles.item} data-stat-key={id}>
            <span className={styles.dot} aria-hidden="true" />
            <span className={styles.label}>{t(label)}</span>
            <bdi className={styles.value}>{value == null ? "—" : formatNumber(value, locale)}</bdi>
          </span>
        );
      })}
    </div>
  );
}
