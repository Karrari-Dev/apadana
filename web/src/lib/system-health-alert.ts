export type HealthAlertLevel = "none" | "warn" | "critical";

export function healthAlertDotVariant(
  level: HealthAlertLevel,
): "danger" | "warning" | null {
  if (level === "critical") return "danger";
  if (level === "warn") return "warning";
  return null;
}
