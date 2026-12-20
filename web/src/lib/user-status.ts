import type { StatusDotVariant } from "@/components/enterprise/status-dot";
import type { User } from "@/types/api";

export type UserDisplayStatus = "active" | "disabled" | "expired" | "exhausted";

export function isUserQuotaExhausted(user: Pick<User, "data_limit_bytes" | "usage_bytes">): boolean {
  return (
    user.data_limit_bytes != null &&
    user.data_limit_bytes > 0 &&
    user.usage_bytes != null &&
    user.usage_bytes >= user.data_limit_bytes
  );
}

export function getUserDisplayStatus(user: User): UserDisplayStatus {
  if (user.expiry_date && new Date(user.expiry_date) < new Date()) return "expired";
  if (isUserQuotaExhausted(user)) return "exhausted";
  if (!user.is_active) return "disabled";
  return "active";
}

export function getUserStatusDotVariant(status: UserDisplayStatus): StatusDotVariant {
  if (status === "active") return "success";
  if (status === "expired") return "warning";
  if (status === "exhausted") return "danger";
  return "muted";
}

export function getUserStatusBadgeVariant(
  status: UserDisplayStatus,
): "success" | "warning" | "destructive" | "muted" {
  if (status === "active") return "success";
  if (status === "expired") return "warning";
  if (status === "exhausted") return "destructive";
  return "muted";
}

export function getUserStatusLabelKey(status: UserDisplayStatus):
  | "users.status.active"
  | "users.status.disabled"
  | "users.status.exhausted"
  | "users.filters.statusExpired" {
  if (status === "active") return "users.status.active";
  if (status === "expired") return "users.filters.statusExpired";
  if (status === "exhausted") return "users.status.exhausted";
  return "users.status.disabled";
}

export function userProtocols(user: User): string[] {
  const items: string[] = [];
  if (user.openvpn_enabled) items.push("openvpn");
  if (user.wireguard_enabled) items.push("wireguard");
  if (user.anyconnect_enabled) items.push("anyconnect");
  if (user.l2tp_ipsec_enabled) items.push("l2tp");
  return items;
}
