"use client";

import { ChevronLeft, ChevronRight } from "lucide-react";
import { ResellerQuotaBanner } from "@/components/resellers/reseller-quota-banner";
import { AuthFooter } from "@/components/auth/auth-footer";
import { ApadanaLogo } from "@/components/brand/apadana-logo";
import { groupedVisibleNavItems } from "@/components/layout/nav-items";
import { SidebarNavigation, type SidebarGroups } from "@/components/layout/sidebar-navigation";
import { PanelNavLink } from "@/components/navigation/panel-nav-link";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { useInternalPathname } from "@/components/providers/panel-prefix-provider";
import { useNodesHealthAlert } from "@/hooks/use-nodes-health-alert";
import { useSidebarCollapsed } from "@/hooks/use-sidebar-collapsed";
import type { NavAlerts } from "@/lib/nav-alerts";
import { panelLatinFont } from "@/lib/panel-typography";
import styles from "./sidebar.module.css";

export function Sidebar({ internalPathOverride }: { internalPathOverride?: string } = {}) {
  const routePath = useInternalPathname();
  const internalPath = internalPathOverride ?? routePath;
  const session = useAdminSession();
  const groups = groupedVisibleNavItems(session?.permissions, session?.role);
  const { level: nodesLevel } = useNodesHealthAlert();
  const alerts = { nodes: nodesLevel };
  const { collapsed, toggle } = useSidebarCollapsed();

  return <SidebarView groups={groups} internalPath={internalPath} alerts={alerts} collapsed={collapsed} onToggle={toggle} quota={session?.role === "reseller" && !collapsed ? <ResellerQuotaBanner /> : null} />;
}

export function SidebarView({ groups, internalPath, alerts, collapsed, onToggle, quota }: {
  groups: SidebarGroups;
  internalPath: string;
  alerts: NavAlerts;
  collapsed: boolean;
  onToggle: () => void;
  quota?: React.ReactNode;
}) {
  const { t } = useI18n();

  return (
    <aside className={`apd-neo-tokens app-sidebar hidden shrink-0 flex-col md:flex ${styles.surface} ${styles.sidebar} ${panelLatinFont.variable}`} data-collapsed={collapsed} data-sidebar-redesign>
      <div className={styles.topRow}>
        <PanelNavLink href={groups[0]?.items[0]?.href ?? "/users"} className={styles.brand} aria-label="APADANA overview home">
          <div className={styles.brandMark}><ApadanaLogo size="sm" /></div>
          <div className={styles.brandText}>
            <p className={styles.brandName}>APADANA</p>
            <p className={styles.brandSubtitle}>Multi-Protocol VPN</p>
          </div>
        </PanelNavLink>
        <button
          type="button"
          className={styles.toggle}
          onClick={onToggle}
          aria-expanded={!collapsed}
          aria-label={collapsed ? t("common.expandSidebar") : t("common.collapseSidebar")}
          title={collapsed ? t("common.expandSidebar") : t("common.collapseSidebar")}
        >
          {collapsed ? (
            <ChevronRight className="h-4 w-4 rtl:rotate-180" aria-hidden="true" />
          ) : (
            <ChevronLeft className="h-4 w-4 rtl:rotate-180" aria-hidden="true" />
          )}
        </button>
      </div>
      <SidebarNavigation groups={groups} internalPath={internalPath} alerts={alerts} collapsed={collapsed} />
      {quota}
      <AuthFooter compact />
    </aside>
  );
}
