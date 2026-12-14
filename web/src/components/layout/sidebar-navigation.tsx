"use client";

import { NavItemRow } from "@/components/layout/nav-item-row";
import type { groupedVisibleNavItems } from "@/components/layout/nav-items";
import { useI18n } from "@/components/providers/i18n-provider";
import { isNavItemActive } from "@/lib/nav-active";
import type { NavAlerts } from "@/lib/nav-alerts";
import styles from "./sidebar.module.css";

export type SidebarGroups = ReturnType<typeof groupedVisibleNavItems>;

export function SidebarNavigation({ groups, internalPath, alerts, collapsed = false, onNavigate }: {
  groups: SidebarGroups;
  internalPath: string;
  alerts: NavAlerts;
  collapsed?: boolean;
  onNavigate?: () => void;
}) {
  const { t } = useI18n();
  return (
    <nav className={styles.navigation}>
      {groups.map((group) => (
        <div key={group.key} className={styles.group}>
          <p className={styles.groupLabel}>{t(`nav.${group.key}`)}</p>
          <div className={styles.items}>
            {group.items.map((item) => (
              <NavItemRow key={item.href} item={item} className={styles.item}
                active={isNavItemActive(internalPath, item.href)} alerts={alerts}
                collapsed={collapsed} onClick={onNavigate} />
            ))}
          </div>
        </div>
      ))}
    </nav>
  );
}
