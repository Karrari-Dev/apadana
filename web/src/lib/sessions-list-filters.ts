import { parseCsvFilter, serializeCsvFilter } from "@/lib/users-list-filters";

export const SESSION_PROTOCOL_FILTERS = ["openvpn", "wireguard", "anyconnect", "l2tp_ipsec"] as const;

export type SessionProtocolFilter = (typeof SESSION_PROTOCOL_FILTERS)[number];
export type SessionActiveFilter = "active" | "all";

export type SessionListFilterState = {
  page: number;
  username: string;
  protocol: string;
  node: string;
  active: SessionActiveFilter;
};

export function parseSessionProtocolFilter(raw: string | null | undefined): SessionProtocolFilter[] {
  return parseCsvFilter(raw === "all" ? "" : raw, SESSION_PROTOCOL_FILTERS);
}

export function serializeSessionProtocolFilter(values: readonly SessionProtocolFilter[]): string {
  return serializeCsvFilter(values) ?? "all";
}

export function parseSessionNodeFilter(raw: string | null | undefined): string {
  if (!raw || raw === "all") return "all";
  return /^[1-9]\d*$/.test(raw) && Number.isSafeInteger(Number(raw)) ? raw : "all";
}

export function parseSessionActiveFilter(raw: string | null | undefined): SessionActiveFilter {
  return raw === "all" ? "all" : "active";
}

export function parseSessionListFilters(search: string): SessionListFilterState {
  const params = new URLSearchParams(search);
  const page = params.get("page") ?? "";
  const username = (params.get("username") ?? "").trim();
  return {
    page: /^[1-9]\d*$/.test(page) && Number(page) <= 20_001 ? Number(page) : 1,
    username: !/[\r\n\0]/.test(username) && new TextEncoder().encode(username).length <= 96 ? username : "",
    protocol: serializeSessionProtocolFilter(parseSessionProtocolFilter(params.get("protocol"))),
    node: parseSessionNodeFilter(params.get("node")),
    active: parseSessionActiveFilter(params.get("active")),
  };
}

export function serializeSessionListFilters(filters: SessionListFilterState): string {
  const params = new URLSearchParams();
  if (filters.page > 1) params.set("page", String(filters.page));
  if (filters.username.trim()) params.set("username", filters.username.trim());
  if (filters.protocol !== "all") params.set("protocol", filters.protocol);
  if (filters.node !== "all") params.set("node", filters.node);
  if (filters.active !== "active") params.set("active", filters.active);
  return params.toString();
}

export function countActiveSessionFilters(input: {
  protocols: readonly string[];
  node: string;
  active: string;
}): number {
  let count = input.protocols.length;
  if (input.node && input.node !== "all") count += 1;
  if (input.active === "all") count += 1;
  return count;
}
