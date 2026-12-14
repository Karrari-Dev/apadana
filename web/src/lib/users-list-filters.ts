export const USER_STATUS_FILTERS = ["active", "disabled", "expired"] as const;
export const USER_PROTOCOL_FILTERS = ["openvpn", "wireguard", "anyconnect", "l2tp"] as const;
export const USER_ONLINE_FILTERS = ["yes", "no"] as const;

export type UserStatusFilter = (typeof USER_STATUS_FILTERS)[number];
export type UserProtocolFilter = (typeof USER_PROTOCOL_FILTERS)[number];
export type UserOnlineFilter = (typeof USER_ONLINE_FILTERS)[number];

export function parseCsvFilter<T extends string>(
  raw: string | null | undefined,
  allowed: readonly T[],
): T[] {
  if (!raw || raw === "all") return [];
  const selected = new Set<string>();
  for (const part of raw.split(",")) {
    const key = part.trim().toLowerCase();
    if (!key || key === "all") continue;
    selected.add(key);
  }
  return allowed.filter((id) => selected.has(id));
}

export function serializeCsvFilter(values: readonly string[]): string | null {
  return values.length > 0 ? values.join(",") : null;
}

export function toggleFilterValue<T extends string>(selected: readonly T[], value: T): T[] {
  return selected.includes(value) ? selected.filter((item) => item !== value) : [...selected, value];
}

export type UsersListQueryParams = {
  limit: number;
  offset?: number;
  username?: string;
  status?: string;
  protocol?: string;
  online?: boolean;
  reseller_id?: number;
};

export function usersListQueryKey(params: UsersListQueryParams, actor: string) {
  return [
    "users",
    "page",
    params.offset ?? 0,
    params.limit,
    params.username ?? "",
    params.status ?? "all",
    params.protocol ?? "all",
    params.online ?? "all",
    params.reseller_id ?? "mine",
    actor,
  ] as const;
}

export function countActiveUserFilters(input: {
  statuses: readonly string[];
  protocols: readonly string[];
  online: string;
  reseller: string;
  isReseller: boolean;
}): number {
  let count = input.statuses.length + input.protocols.length;
  if (input.online === "yes" || input.online === "no") count += 1;
  if (!input.isReseller && input.reseller !== "mine") count += 1;
  return count;
}
