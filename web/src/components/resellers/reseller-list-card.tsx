"use client";

import type { ReactNode } from "react";
import { useI18n } from "@/components/providers/i18n-provider";
import { Badge } from "@/components/ui/badge";
import { ProtocolBadge } from "@/components/users/protocol-badge";
import { formatSpeedLimit } from "@/lib/speed-units";
import { formatBytes, formatDate } from "@/lib/utils";
import type { ResellerListItem } from "@/types/api";
import styles from "./reseller-list-card.module.css";

export function ResellerListCard({ item, actions }: {
  item: ResellerListItem;
  actions: ReactNode;
}) {
  const { t } = useI18n();
  const pool = item.traffic_pool_bytes ?? 0;
  const status = item.expired ? t("resellers.expired") : t(item.is_active ? "common.active" : "common.disabled");
  const unlimited = t("common.unlimited");

  return (
    <article className={styles.card}>
      <header className={styles.header}>
        <h3 className="user-name" dir="auto">{item.username}</h3>
        <Badge variant={item.expired ? "destructive" : item.is_active ? "success" : "outline"}>{status}</Badge>
      </header>
      <dl className={styles.metrics}>
        <div>
          <dt>{t("resellers.quotaUsers")}</dt>
          <dd><bdi>{item.stats.user_count}/{item.max_users ?? unlimited}</bdi></dd>
          <dd className={styles.note}>{t("resellers.activeCount", { count: item.stats.active_user_count })}</dd>
        </div>
        <div>
          <dt>{t("resellers.quotaTraffic")}</dt>
          <dd><bdi>{formatBytes(item.stats.usage_bytes)}{pool ? ` / ${formatBytes(pool)}` : ""}</bdi></dd>
          {pool === 0 ? <dd className={styles.note}>{unlimited}</dd> : null}
          {pool > 0 && item.cap_allocation ? (
            <dd className={styles.note}><bdi>{formatBytes(item.stats.allocated_bytes)}</bdi> · {t("resellers.capAllocationBadge")}</dd>
          ) : null}
        </div>
        <div>
          <dt>{t("resellers.colExpiry")}</dt>
          <dd data-expired={item.expired || undefined}>{item.expires_at ? formatDate(item.expires_at) : unlimited}</dd>
        </div>
        <div>
          <dt>{t("resellers.colSpeed")}</dt>
          <dd><bdi>{item.speed_limit_kbps ? formatSpeedLimit(item.speed_limit_kbps) : unlimited}</bdi></dd>
        </div>
        <div>
          <dt>{t("resellers.quotaNodes")}</dt>
          <dd>{item.allowed_node_ids.length ? t("resellers.nodeCount", { count: item.allowed_node_ids.length }) : t("resellers.allNodes")}</dd>
        </div>
        {item.last_login_at ? (
          <div>
            <dt>{t("resellers.colLastLogin")}</dt>
            <dd>{formatDate(item.last_login_at)}</dd>
          </div>
        ) : null}
      </dl>
      {item.panel_listening === false || item.stats.pool_exceeded || (item.cap_allocation && item.stats.unlimited_user_count > 0) ? (
        <div className={styles.alerts}>
          {item.panel_listening === false ? <Badge variant="destructive">{t("resellers.portClosed")}</Badge> : null}
          {item.stats.pool_exceeded ? <Badge variant="destructive">{t("resellers.poolFull")}</Badge> : null}
          {item.cap_allocation && item.stats.unlimited_user_count > 0 ? (
            <Badge variant="destructive">{t("resellers.unlimitedUsersBadge", { count: item.stats.unlimited_user_count })}</Badge>
          ) : null}
        </div>
      ) : null}
      <footer className={styles.footer}>
        <dl className={styles.protocols}>
          <div>
            <dt>{t("resellers.quotaProtocols")}</dt>
            <dd>{item.allowed_protocols.length ? item.allowed_protocols.map((protocol) => (
              <ProtocolBadge key={protocol} protocol={protocol} />
            )) : t("common.none")}</dd>
          </div>
        </dl>
        <div className={styles.controls}>
          {actions}
        </div>
      </footer>
    </article>
  );
}
