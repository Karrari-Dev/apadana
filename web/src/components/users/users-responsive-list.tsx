"use client";

import { useState } from "react";
import { flexRender, type Row, type Table } from "@tanstack/react-table";
import { ChevronDown } from "lucide-react";
import { useI18n } from "@/components/providers/i18n-provider";
import { Button } from "@/components/ui/button";
import { getUserDisplayStatus } from "@/lib/user-status";
import type { User } from "@/types/api";
import styles from "./users.module.css";

function cell(row: Row<User>, id: string) {
  return <UserCell row={row} id={id} />;
}

function UserCell({ row, id }: { row: Row<User>; id: string }) {
  const value = row.getVisibleCells().find((candidate) => candidate.column.id === id);
  if (!value) return null;
  const render = value.column.columnDef.cell;
  return typeof render === "function"
    ? render(value.getContext())
    : flexRender(render, value.getContext());
}


export function UsersResponsiveList({ table, onlineUserIds, onlineKnown = true }: { table: Table<User>; onlineUserIds: ReadonlySet<number>; onlineKnown?: boolean }) {
  const { t } = useI18n();
  const [expanded, setExpanded] = useState<string | null>(null);
  const select = table.getHeaderGroups()[0]?.headers.find((header) => header.column.id === "select");
  const selectTemplate = select?.column.columnDef.header;
  const selectHeader = select && (typeof selectTemplate === "function"
    ? selectTemplate(select.getContext()) : flexRender(selectTemplate, select.getContext()));
  return <div className={styles.listScroll}>
    <table className={styles.table} data-users-responsive-list>
      <thead><tr>
        <th><div className={styles.nameHeading}>
          {selectHeader}
          {t("users.columns.username")}
        </div></th>
        <th>{t("users.columns.account")}</th>
        <th>{t("users.columns.protocols")}</th>
        <th>{t("users.columns.traffic")}</th>
        <th>{t("users.columns.speedLimit")}</th>
        <th>{t("users.columns.expiry")}</th>
        <th>{t("users.columns.maxConn")}</th>
        <th><span className="sr-only">{t("users.rowActions.more")}</span></th>
      </tr></thead>
      {table.getRowModel().rows.map((row) => {
        const user = row.original;
        const status = getUserDisplayStatus(user);
        const open = expanded === row.id;
        const detailId = `user-row-${row.id}-details`;
        return <UserRows key={row.id} row={row} open={open} detailId={detailId}
          onToggle={() => setExpanded(open ? null : row.id)} status={status} online={onlineKnown ? onlineUserIds.has(user.id) : null} />;
      })}
    </table>
  </div>;
}

function UserRows({ row, open, detailId, onToggle, status, online }: {
  row: Row<User>; open: boolean; detailId: string; onToggle: () => void;
  status: ReturnType<typeof getUserDisplayStatus>; online: boolean | null;
}) {
  const { t } = useI18n();
  const connectionLabel = online == null ? t("go.unknown") : t(online ? "users.status.online" : "users.status.offline");
  return <tbody className={styles.rowGroup} data-user-card={row.original.id} data-selected={row.getIsSelected() || undefined}>
    <tr className={styles.row} data-user-row={row.original.id} data-selected={row.getIsSelected() || undefined}>
      <td className={styles.identity}>
        {cell(row, "select")}
        <span className={styles.avatar} data-online={online == null ? "unknown" : online} role="img" aria-label={connectionLabel} title={connectionLabel}>{row.original.username.slice(0, 2).toUpperCase()}</span>
        <div className={styles.name}>{cell(row, "username")}</div>
      </td>
      <td className={styles.status}>
        <span className={styles.statusPill} data-status={status}>
          {cell(row, "statusDot")}
          {status === "expired" ? t("users.filters.statusExpired")
            : row.original.is_active ? t("users.status.active") : t("users.status.disabled")}
        </span>
      </td>
      <td className={styles.protocols}>{cell(row, "protocols")}</td>
      <td className={styles.usage}>{cell(row, "usage")}</td>
      <td className={styles.inlineSpeed} data-user-inline-speed>{cell(row, "speed")}</td>
      <td className={styles.expiry}>{cell(row, "expiry")}</td>
      <td className={styles.inlineConnections} data-user-inline-connections>{cell(row, "connections")}</td>
      <td className={styles.actions}>
        {cell(row, "active")}
        {cell(row, "actions")}
        <Button className={styles.expand} variant="secondary" size="icon" type="button"
          aria-label={`${t("users.rowActions.details")}: ${row.original.username}`}
          aria-expanded={open} aria-controls={detailId} onClick={onToggle}>
          <ChevronDown className="h-4 w-4" />
        </Button>
      </td>
    </tr>
    {open ? <tr className={styles.mobileDetails} id={detailId}><td colSpan={8}>
      <dl className={styles.detailGrid}>
        <div><dt>{t("users.columns.speedLimit")}</dt><dd>{cell(row, "speed")}</dd></div>
        <div><dt>{t("users.columns.maxConn")}</dt><dd>{cell(row, "connections")}</dd></div>
        {row.original.note ? <div className={styles.detailWide}><dt>{t("users.form.note")}</dt><dd>{row.original.note}</dd></div> : null}
      </dl>
    </td></tr> : null}
  </tbody>;
}
