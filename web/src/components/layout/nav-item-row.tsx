"use client";

import { HealthAlertDot } from "@/components/layout/health-alert-dot";
import type { NavItem } from "@/components/layout/nav-items";
import { PanelNavLink } from "@/components/navigation/panel-nav-link";
import { useI18n } from "@/components/providers/i18n-provider";
import { navLinkBase, navLinkClass } from "@/lib/nav-active";
import { navAlertFor, type NavAlerts } from "@/lib/nav-alerts";
import { cn } from "@/lib/utils";

export function NavItemRow({
  item,
  active,
  className,
  onClick,
  alerts,
  collapsed = false,
}: {
  item: NavItem;
  active: boolean;
  className?: string;
  onClick?: () => void;
  alerts: NavAlerts;
  collapsed?: boolean;
}) {
  const { t } = useI18n();
  const Icon = item.icon;
  const label = t(`nav.${item.labelKey}`);
  const alert = navAlertFor(alerts, item.href);
  const alertLabel = alert ? `${label} — ${t(alert.labelKey)}` : label;

  return (
    <PanelNavLink
      href={item.href}
      onClick={onClick}
      aria-current={active ? "page" : undefined}
      aria-label={alertLabel}
      title={collapsed || alert ? alertLabel : undefined}
      className={cn(navLinkBase, navLinkClass(active), className)}
    >
      <Icon className={cn("h-4 w-4 shrink-0", active ? "text-accent-text" : "text-muted-foreground")} />
      <span className="sidebar-label min-w-0 truncate">{label}</span>
      {alert ? (
        <HealthAlertDot level={alert.level} pulse={!active} className="nav-alert-dot ms-auto" />
      ) : null}
    </PanelNavLink>
  );
}
