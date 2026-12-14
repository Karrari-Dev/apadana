import type { User } from "@/types/api";

export type UserDisplayStatus = "active" | "disabled" | "expired";

export function getUserDisplayStatus(user: User): UserDisplayStatus {
  if (!user.is_active) return "disabled";
  if (user.expiry_date && new Date(user.expiry_date) < new Date()) return "expired";
  return "active";
}

export function userProtocols(user: User): string[] {
  const items: string[] = [];
  if (user.openvpn_enabled) items.push("openvpn");
  if (user.wireguard_enabled) items.push("wireguard");
  if (user.anyconnect_enabled) items.push("anyconnect");
  if (user.l2tp_ipsec_enabled) items.push("l2tp");
  return items;
}
