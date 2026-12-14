import { parseCsvFilter, USER_PROTOCOL_FILTERS, USER_STATUS_FILTERS } from "@/lib/users-list-filters";

export type GoUsersFilters = {
  page: number;
  username: string;
  status: string;
  protocol: string;
  owner: string;
  online: boolean;
};

export function goUsersFilters(params: Pick<URLSearchParams, "get">, isAdmin: boolean): GoUsersFilters {
  const page = params.get("page") ?? "";
  const username = (params.get("username") ?? "").trim();
  const requestedOwner = params.get("owner") ?? "";
  const ownerId = Number(requestedOwner);
  const owner = isAdmin && (requestedOwner === "all" ||
    (/^[1-9]\d*$/.test(requestedOwner) && Number.isSafeInteger(ownerId))) ? requestedOwner : "mine";
  return {
    page: /^[1-9]\d*$/.test(page) && Number(page) <= 20_001 ? Number(page) : 1,
    username: !username.includes("\0") && Array.from(username).length <= 96 ? username : "",
    status: parseCsvFilter(params.get("status"), USER_STATUS_FILTERS).join(",") || "all",
    protocol: parseCsvFilter(params.get("protocol"), USER_PROTOCOL_FILTERS).join(",") || "all",
    owner,
    online: params.get("online") === "true",
  };
}

export function goUsersAddress(pathname: string, values: GoUsersFilters): string {
  const params = new URLSearchParams();
  if (values.username) params.set("username", values.username);
  if (values.status !== "all") params.set("status", values.status);
  if (values.protocol !== "all") params.set("protocol", values.protocol);
  if (values.owner !== "mine") params.set("owner", values.owner);
  if (values.online) params.set("online", "true");
  if (values.page > 1) params.set("page", String(values.page));
  const search = params.toString();
  return search ? `${pathname}?${search}` : pathname;
}
