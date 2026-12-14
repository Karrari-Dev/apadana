import {
  Activity,
  Code,
  FileText,
  KeyRound,
  LayoutDashboard,
  Network,
  Settings,
  Store,
  Users,
  Waypoints,
} from "lucide-react";
import {
  canAccessLogs,
  canAccessSettings,
  canManageResellers,
  canReadApiKeys,
  canReadNodes,
  canReadStats,
  canReadUsers,
} from "@/lib/permissions";

export const navItems = [
  { href: "/dashboard", labelKey: "overview", icon: LayoutDashboard, scope: "stats.read" as const },
  { href: "/users", labelKey: "users", icon: Users, scope: "users.read" as const },
  { href: "/sessions", labelKey: "sessions", icon: Activity, scope: "stats.read" as const },
  { href: "/nodes", labelKey: "nodes", icon: Network, scope: "nodes.read" as const },
  { href: "/traffic", labelKey: "traffic", icon: Waypoints, scope: "stats.read" as const },
  { href: "/api-docs", labelKey: "apiDocs", icon: Code, scope: "api_keys.read" as const },
  { href: "/api-keys", labelKey: "apiKeys", icon: KeyRound, scope: "api_keys.read" as const },
  { href: "/resellers", labelKey: "resellers", icon: Store, scope: "resellers.manage" as const },
  { href: "/logs", labelKey: "logs", icon: FileText, scope: "logs.read" as const },
  { href: "/settings", labelKey: "settings", icon: Settings, scope: "settings.read" as const },
] as const;

export type NavItem = (typeof navItems)[number];

export { canAccessLogs } from "@/lib/permissions";

function canAccessScope(permissions: string[] | undefined, scope: string, role?: string): boolean {
  if (scope === "logs.read") return canAccessLogs(permissions);
  if (scope === "settings.read") return canAccessSettings(permissions, role);
  if (scope === "users.read") return canReadUsers(permissions);
  if (scope === "nodes.read") return canReadNodes(permissions);
  if (scope === "stats.read") return canReadStats(permissions);
  if (scope === "resellers.manage") return canManageResellers(permissions);
  if (scope === "api_keys.read") return canReadApiKeys(permissions);
  return false;
}

export function visibleNavItems(permissions: string[] | undefined, role?: string) {
  return navItems.filter((item) => {
    if (role === "reseller" && item.href === "/traffic") return false;
    if (role === "reseller" && (item.href === "/dashboard" || item.href === "/sessions")) return canReadUsers(permissions);
    return canAccessScope(permissions, item.scope, role);
  });
}

const NAV_GROUPS = [
  { key: "groupMain" as const, hrefs: ["/dashboard", "/users", "/sessions"] },
  { key: "groupInfra" as const, hrefs: ["/nodes", "/traffic"] },
  { key: "groupManage" as const, hrefs: ["/api-docs", "/api-keys", "/resellers", "/logs", "/settings"] },
];

export function groupedVisibleNavItems(permissions: string[] | undefined, role?: string) {
  const visible = visibleNavItems(permissions, role);
  return NAV_GROUPS.map((group) => ({
    key: group.key,
    items: visible.filter((item) => (group.hrefs as readonly string[]).includes(item.href)),
  })).filter((group) => group.items.length > 0);
}
