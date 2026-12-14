import type { HealthAlertLevel } from "@/lib/system-health-alert";


export type NavAlerts = {
  nodes: HealthAlertLevel;
};

export const NO_NAV_ALERTS: NavAlerts = { nodes: "none" };

const ALERT_BY_HREF: Record<string, { key: keyof NavAlerts; labelKey: string }> = {
  "/nodes": { key: "nodes", labelKey: "nav.nodesHealthAlert" },
};

export function navAlertFor(
  alerts: NavAlerts,
  href: string,
): { level: HealthAlertLevel; labelKey: string } | null {
  const mapping = ALERT_BY_HREF[href];
  if (!mapping) return null;
  const level = alerts[mapping.key];
  if (level === "none") return null;
  return { level, labelKey: mapping.labelKey };
}

export function highestNavAlert(alerts: NavAlerts): HealthAlertLevel {
  const levels = Object.values(alerts);
  if (levels.includes("critical")) return "critical";
  if (levels.includes("warn")) return "warn";
  return "none";
}
