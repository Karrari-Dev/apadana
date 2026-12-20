"use client";

import type { ReactNode } from "react";
import { useI18n } from "@/components/providers/i18n-provider";
import { Badge } from "@/components/ui/badge";
import { ProtocolBadge } from "@/components/users/protocol-badge";
import { formatSpeedLimit } from "@/lib/speed-units";
import { formatBytes, formatDate } from "@/lib/utils";
import type { ResellerListItem } from "@/types/api";
import styles from "./reseller-table.module.css";

const headers = [
  "auth.username", "resellers.colStatus", "resellers.quotaUsers", "resellers.quotaTraffic",
  "resellers.colPool", "resellers.colExpiry", "resellers.colSpeed", "resellers.quotaNodes",
  "resellers.quotaProtocols", "resellers.colLastLogin", "common.actions",
] as const;

export function ResellerTable({ items, renderActions }: {
  items: ResellerListItem[];
  renderActions: (item: ResellerListItem) => ReactNode;
}) {
  const { t } = useI18n();
  const unlimited = t("common.unlimited");
  return (
    <div className={styles.frame} data-view="table" role="region" aria-label={t("resellers.title")} tabIndex={0}>
      <table className={styles.table} data-view="table">
        <thead>
          <tr>{headers.map((key) => <th key={key} scope="col">{t(key)}</th>)}</tr>
        </thead>
        <tbody>
          {items.map((item) => {
            const pool = item.traffic_pool_bytes ?? 0;
            const poolBytes = item.cap_allocation ? item.stats.allocated_bytes : item.stats.usage_bytes;
            return (
              <tr key={item.id} className={styles.row}>
                <th scope="row">
                  <bdi className={`user-name ${styles.name}`} title={item.username}>{item.username}</bdi>
                  {item.panel_listening === false ? <span className={styles.portClosed}>{t("resellers.portClosed")}</span> : null}
                </th>
                <td>
                  {(() => {
                    const rState = item.expired ? "expired" : item.stats.pool_exceeded ? "exhausted" : !item.is_active ? "disabled" : "active";
                    const rVariant = rState === "active" ? "success" : rState === "expired" ? "warning" : rState === "exhausted" ? "destructive" : "muted";
                    const rLabel = rState === "disabled" ? t("common.disabled") : rState === "expired" ? t("resellers.expired") : rState === "exhausted" ? t("resellers.poolFull") : t("common.active");
                    return <Badge variant={rVariant}>{rLabel}</Badge>;
                  })()}
                </td>
                <td>
                  <bdi>{item.stats.user_count}/{item.max_users ?? unlimited}</bdi>
                  <span className={styles.note}>{t("resellers.activeCount", { count: item.stats.active_user_count })}</span>
                </td>
                <td><bdi>{formatBytes(item.stats.usage_bytes)}</bdi></td>
                <td>
                  {pool ? <bdi>{formatBytes(poolBytes)} / {formatBytes(pool)}</bdi> : unlimited}
                  {pool && item.cap_allocation ? <span className={styles.note}>{t("resellers.capAllocationBadge")}</span> : null}
                  {item.cap_allocation && item.stats.unlimited_user_count > 0 ? (
                    <Badge variant="warning" className={styles.note}>{t("resellers.unlimitedUsersBadge", { count: item.stats.unlimited_user_count })}</Badge>
                  ) : null}
                  {item.stats.pool_exceeded ? <Badge variant="destructive" className={styles.note}>{t("resellers.poolFull")}</Badge> : null}
                </td>
                <td className={item.expired ? "text-destructive" : undefined}>{item.expires_at ? formatDate(item.expires_at) : unlimited}</td>
                <td><bdi>{item.speed_limit_kbps ? formatSpeedLimit(item.speed_limit_kbps) : unlimited}</bdi>{item.tiered_speed?.enabled ? <Badge variant="warning" className={styles.note}>{t("resellers.enforcedTieredBadge")}</Badge> : null}{item.allow_tiered_speed ? <Badge variant="secondary" className={styles.note}>{t("resellers.allowTieredBadge")}</Badge> : null}</td>
                <td>{item.allowed_node_ids.length ? t("resellers.nodeCount", { count: item.allowed_node_ids.length }) : t("resellers.allNodes")}</td>
                <td>
                  <div className={styles.protocols}>{item.allowed_protocols.length ? item.allowed_protocols.map((protocol) => (
                    <ProtocolBadge key={protocol} protocol={protocol} />
                  )) : t("common.none")}</div>
                </td>
                <td>{item.last_login_at ? formatDate(item.last_login_at) : "—"}</td>
                <td><div className={styles.actions}>{renderActions(item)}</div></td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
