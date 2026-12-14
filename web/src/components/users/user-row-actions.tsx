"use client";

import { useRef, type ReactNode } from "react";
import { Link2, MoreHorizontal, PackageOpen, Pencil, RefreshCw, Trash2 } from "lucide-react";
import { useI18n } from "@/components/providers/i18n-provider";
import { Button } from "@/components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import shellStyles from "@/components/layout/panel-shell.module.css";
import styles from "./users.module.css";

interface UserRowActionsProps {
  onExport: () => void;
  onExportHover?: () => void;
  onSubscription: () => void;
  onEdit: () => void;
  onResetTraffic: () => void;
  onDelete: () => void;
  resettingTraffic?: boolean;
  deleting?: boolean;
  readOnly?: boolean;
  compact?: boolean;
  supplementalDetails?: ReactNode;
}

function stopRowClick(event: React.MouseEvent) {
  event.stopPropagation();
}

export function UserRowActions({
  onExport,
  onExportHover,
  onSubscription,
  onEdit,
  onResetTraffic,
  onDelete,
  resettingTraffic,
  deleting,
  readOnly = false,
  compact = false,
  supplementalDetails,
}: UserRowActionsProps) {
  const { t } = useI18n();
  const moreTriggerRef = useRef<HTMLButtonElement>(null);

  if (compact) return <div data-user-compact-actions onClick={stopRowClick}>
    <Button data-user-export type="button" variant="secondary" size="icon"
      title={t("users.rowActions.exportConfigs")} aria-label={t("users.rowActions.exportConfigs")}
      onMouseEnter={onExportHover} onFocus={onExportHover} onClick={onExport}>
      <PackageOpen className="h-4 w-4" />
    </Button>
    {!readOnly ? <Button type="button" variant="secondary" size="icon"
      title={t("users.rowActions.editUser")} aria-label={t("users.rowActions.editUser")} onClick={onEdit}>
      <Pencil className="h-4 w-4" />
    </Button> : null}
    <DropdownMenu>
      <DropdownMenuTrigger asChild><Button ref={moreTriggerRef} type="button" variant="secondary" size="icon"
        aria-label={t("users.rowActions.more")} title={t("users.rowActions.more")}><MoreHorizontal className="h-4 w-4" /></Button></DropdownMenuTrigger>
      <DropdownMenuContent align="end" collisionPadding={16}
        className={`apd-neo-tokens ${shellStyles.dialog} ${styles.rowMenu}`}>
        {supplementalDetails}
        <DropdownMenuItem className={styles.mobileExport} onSelect={onExport}><PackageOpen className="h-4 w-4" />{t("users.rowActions.exportConfigs")}</DropdownMenuItem>
        <DropdownMenuItem onSelect={() => {
          moreTriggerRef.current?.focus({ preventScroll: true });
          onSubscription();
        }}><Link2 className="h-4 w-4" />{t("users.rowActions.subscriptionLink")}</DropdownMenuItem>
        {!readOnly ? <>
          <DropdownMenuItem disabled={resettingTraffic} onSelect={onResetTraffic}><RefreshCw className="h-4 w-4" />{t("users.rowActions.resetTraffic")}</DropdownMenuItem>
          <DropdownMenuItem disabled={deleting} className="text-destructive" onSelect={onDelete}><Trash2 className="h-4 w-4" />{t("users.rowActions.deletePermanent")}</DropdownMenuItem>
        </> : null}
      </DropdownMenuContent>
    </DropdownMenu>
  </div>;

  return (
    <div className="flex items-center justify-end gap-0.5" onClick={stopRowClick}>
      <Button
        type="button"
        variant="secondary"
        size="icon"
        className="h-8 w-8 text-muted-foreground hover:text-foreground"
        title={t("users.rowActions.exportConfigs")}
        onMouseEnter={onExportHover}
        onFocus={onExportHover}
        onClick={(e) => {
          stopRowClick(e);
          onExport();
        }}
      >
        <PackageOpen className="h-4 w-4" />
        <span className="sr-only">{t("users.rowActions.export")}</span>
      </Button>

      <Button
        type="button"
        variant="secondary"
        size="icon"
        className="h-8 w-8 text-muted-foreground hover:text-foreground"
        title={t("users.rowActions.subscriptionLink")}
        onClick={(e) => {
          stopRowClick(e);
          onSubscription();
        }}
      >
        <Link2 className="h-4 w-4" />
        <span className="sr-only">{t("users.rowActions.subscription")}</span>
      </Button>

      {!readOnly ? (
        <>
          <Button
            type="button"
            variant="secondary"
            size="icon"
            className="h-8 w-8 text-muted-foreground hover:text-foreground"
            title={t("users.rowActions.editUser")}
            onClick={(e) => {
              stopRowClick(e);
              onEdit();
            }}
          >
            <Pencil className="h-4 w-4" />
            <span className="sr-only">{t("users.rowActions.edit")}</span>
          </Button>

          <Button
            type="button"
            variant="secondary"
            size="icon"
            className="h-8 w-8 text-muted-foreground hover:text-foreground"
            title={t("users.rowActions.resetTraffic")}
            disabled={resettingTraffic}
            onClick={(e) => {
              stopRowClick(e);
              onResetTraffic();
            }}
          >
            <RefreshCw className="h-4 w-4" />
            <span className="sr-only">{t("users.rowActions.resetTraffic")}</span>
          </Button>

          <Button
            type="button"
            variant="destructive"
            size="icon"
            className="h-8 w-8"
            title={t("users.rowActions.deletePermanent")}
            disabled={deleting}
            onClick={(e) => {
              stopRowClick(e);
              onDelete();
            }}
          >
            <Trash2 className="h-4 w-4" />
            <span className="sr-only">{t("users.rowActions.delete")}</span>
          </Button>
        </>
      ) : null}
    </div>
  );
}
