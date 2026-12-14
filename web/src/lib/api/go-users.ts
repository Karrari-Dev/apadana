import { apiFetch, apiText, ApiError } from "@/lib/api/client";
import { getStoredAdmin } from "@/lib/auth/session";
import { secureRandomUUID } from "@/lib/secure-uuid";
import type { User, UserCreatePayload, UserUpdatePayload, CursorPage } from "@/types/api";

export interface GoUsage { state: "accounted" | "accounting_gap" | "unknown"; upload_bytes: number | null; download_bytes: number | null; accounted_at: string | null }
export interface GoSync { node_id: number; state: string; generation: number; desired_revision: number; acknowledged_at: string | null }
export interface GoPolicy {
  state: "waiting_first_use" | "resolved" | "unlimited";
  expiry_mode: "none" | "fixed" | "duration_days" | "first_connection";
  first_observed_at: string | null;
  effective_expires_at: string | null;
}
export interface GoUser extends User {
  revision: number; node_ids: number[];
  reseller_owner?: string;
  expiry_type: "none" | "fixed" | "duration_days" | "first_connection";
  expiry_days: number | null;
  wireguard_usage: GoUsage; wireguard_sync: GoSync[];
  wireguard_policy?: GoPolicy | null;
  location_sync?: "wait" | "done" | "fault" | "offline" | "";
  accepted?: boolean; replay?: boolean; desired_revision?: number;
}

export type GoExpiryView =
  | { state: "unknown" }
  | { state: "waiting_first_use" }
  | { state: "unlimited" }
  | { state: "resolved"; effectiveExpiresAt: string; firstObservedAt: string | null };

function validProjectionInstant(value: unknown): value is string {
  return typeof value === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(value)
    && Number.isFinite(Date.parse(value)) && Date.parse(value) > 0;
}

export function goUserExpiry(user: Pick<GoUser, "wireguard_policy" | "expiry_type">): GoExpiryView {
  const p = user.wireguard_policy;
  if (!p || p.expiry_mode !== user.expiry_type) return { state: "unknown" };
  if (p.first_observed_at !== null && !validProjectionInstant(p.first_observed_at)) return { state: "unknown" };
  if (p.state === "unlimited" && p.expiry_mode === "none" && p.effective_expires_at === null) return { state: "unlimited" };
  if (p.state === "waiting_first_use" && p.expiry_mode === "first_connection" && p.first_observed_at === null && p.effective_expires_at === null) return { state: "waiting_first_use" };
  if (p.state !== "resolved" || p.expiry_mode === "none" || !validProjectionInstant(p.effective_expires_at)) return { state: "unknown" };
  if (p.expiry_mode === "first_connection" && (!validProjectionInstant(p.first_observed_at) || Date.parse(p.first_observed_at) >= Date.parse(p.effective_expires_at))) return { state: "unknown" };
  return { state: "resolved", effectiveExpiresAt: p.effective_expires_at, firstObservedAt: p.first_observed_at };
}

export function goExpiryUnchanged(
  before: Pick<GoUser, "expiry_type" | "expiry_days" | "expiry_date">,
  next: Pick<UserUpdatePayload, "expiry_type" | "expiry_days" | "expiry_date">,
): boolean {
  if (before.expiry_type !== next.expiry_type) return false;
  if (next.expiry_type === "fixed") {
    return Boolean(before.expiry_date && next.expiry_date
      && Date.parse(before.expiry_date) === Date.parse(next.expiry_date));
  }
  return next.expiry_type === "none" || before.expiry_days === next.expiry_days;
}

type WireUser = Omit<GoUser, "usage_bytes" | "usage_rx_bytes" | "usage_tx_bytes" | "data_limit_mb" | "start_date" | "disabled_until" | "grace_until" | "expiry_on_first_connect" | "expiry_duration_days">;

export function decodeGoUser(value: WireUser): GoUser {
  if (!Number.isSafeInteger(value.id) || value.id <= 0 || !Number.isSafeInteger(value.revision) || value.revision <= 0 || !Array.isArray(value.node_ids)) {
    throw new ApiError(apiText("errors.invalidResponse"), 502);
  }
  const usage = value.wireguard_usage;
  const known = (usage?.state === "accounted" || usage?.state === "accounting_gap") && Number.isSafeInteger(usage.upload_bytes) && Number.isSafeInteger(usage.download_bytes) && usage.upload_bytes! >= 0 && usage.download_bytes! >= 0;
  const total = known ? usage.upload_bytes! + usage.download_bytes! : null;
  return {
    ...value, data_limit_mb: null, start_date: null, disabled_until: null, grace_until: null,
    usage_rx_bytes: known ? usage.download_bytes : null,
    usage_tx_bytes: known ? usage.upload_bytes : null,
    usage_bytes: total != null && Number.isSafeInteger(total) ? total : null,
    expiry_on_first_connect: value.expiry_type === "first_connection",
    expiry_duration_days: value.expiry_days,
    node_sync_state: value.location_sync === "wait" ? "retry_pending" : value.location_sync === "fault" ? "failed" : value.location_sync === "offline" ? "offline" : value.location_sync === "done" ? "synced" : null,
  };
}

type Intent = { id: string; revision?: number };
const pending = new Map<string, Intent>();
let actor = "";
function requestIdentity(method: string, target: string, payload: unknown, revision?: number) {
  const current = getStoredAdmin();
  const nextActor = current ? `${current.role}:${current.id}` : "";
  if (nextActor !== actor) { pending.clear(); actor = nextActor; }
  const key = JSON.stringify([method, target, payload]);
  let identity = pending.get(key);
  if (!identity) {
    if (pending.size >= 64) throw new ApiError(apiText("errors.tooManyPending"), 409);
    identity = { id: secureRandomUUID(), revision };
    pending.set(key, identity);
  }
  return { key, identity };
}
async function mutate(method: string, target: string, payload: unknown, revision?: number): Promise<GoUser> {
  if (method !== "POST" && (!Number.isSafeInteger(revision) || revision! <= 0)) throw new ApiError(apiText("errors.userConflict"), 409);
  const { key, identity } = requestIdentity(method, target, payload, revision);
  try {
    const user = decodeGoUser(await apiFetch<WireUser>(target, {
      method, headers: { "Idempotency-Key": identity.id, ...(identity.revision != null ? { "If-Match": `"${identity.revision}"` } : {}) },
      ...(payload !== undefined ? { body: JSON.stringify(payload) } : {}),
    }));
    pending.delete(key);
    return user;
  } catch (error) {
    if (error instanceof ApiError && error.status >= 400 && error.status < 500) pending.delete(key);
    throw error;
  }
}

export interface GoUsersStats {
  total: number;
  active: number;
  online: number;
  expired: number;
}

export const goUsersApi = {
  stats(owner?: string) {
    const query = owner ? `?${new URLSearchParams({ owner })}` : "";
    return apiFetch<GoUsersStats>(`/users/stats${query}`);
  },


  async list(params: { limit?: number; offset?: number; username?: string; status?: string; protocol?: string; owner?: string; online?: boolean } = {}): Promise<CursorPage<GoUser>> {
    const query = new URLSearchParams();
    query.set("limit", String(Math.min(200, Math.max(1, params.limit ?? 50))));
    if (params.offset) query.set("offset", String(params.offset));
    if (params.username?.trim()) query.set("username", params.username.trim());
    if (params.status && params.status !== "all") query.set("status", params.status);
    if (params.protocol && params.protocol !== "all") query.set("protocol", params.protocol);
    if (params.owner) query.set("owner", params.owner);
    if (params.online) query.set("online", "true");
    const page = await apiFetch<CursorPage<WireUser>>(`/users?${query}`);
    return { ...page, items: page.items.map(decodeGoUser) };
  },
  async get(id: number) { return decodeGoUser(await apiFetch<WireUser>(`/users/${id}`)); },
  create(payload: UserCreatePayload) { return mutate("POST", "/users", payload); },
  update(user: GoUser, payload: UserUpdatePayload) { return mutate("PATCH", `/users/${user.id}`, payload, user.revision); },
  delete(user: GoUser) { return mutate("DELETE", `/users/${user.id}`, undefined, user.revision); },
  reset(user: GoUser) { return mutate("POST", `/users/${user.id}/usage/reset`, undefined, user.revision); },
  retry(user: GoUser, nodeID: number, generation: number, peerRevision: number) {
    return mutate("POST", `/users/${user.id}/wireguard/retry`, { node_id: nodeID, expected_generation: generation, expected_peer_revision: peerRevision }, user.revision);
  },
  rekey(user: GoUser, nodeID: number, generation: number, peerRevision: number) {
    return mutate("POST", `/users/${user.id}/wireguard/rekey`, { node_id: nodeID, expected_generation: generation, expected_peer_revision: peerRevision }, user.revision);
  },
};
