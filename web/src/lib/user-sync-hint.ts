import type { User } from "@/types/api";

const IN_FLIGHT_SYNC_STATES = new Set(["pending", "syncing", "retry_pending"]);

export function userSyncInFlight(
  user: Pick<User, "node_sync_state"> | null | undefined,
): boolean {
  return IN_FLIGHT_SYNC_STATES.has(user?.node_sync_state ?? "");
}

export function usersHaveInFlightSync(
  users: Array<Pick<User, "node_sync_state">> | null | undefined,
): boolean {
  return Boolean(users?.some(userSyncInFlight));
}

export function usersSyncPollIntervalMs(
  users: Array<Pick<User, "node_sync_state">> | null | undefined,
  intervalMs: number,
): number | false {
  if (!usersHaveInFlightSync(users)) return false;
  return intervalMs;
}

export function userSyncHint(
  user: Pick<User, "node_sync_state" | "node_sync_error">,
  t: (key: string) => string,
): string | null {
  const state = user.node_sync_state;
  if (!state || state === "synced") return null;
  if (state === "offline") return t("users.sync.nodeOffline");
  if (state === "retry_pending") return t("users.sync.retry_pending");
  if (state === "pending") return t("users.sync.pending");
  if (state === "syncing") return t("users.sync.syncing");
  if (state === "failed") return t("users.sync.failed");
  return t("users.sync.syncing");
}

export function userSyncHintIsError(
  user: Pick<User, "node_sync_state" | "node_sync_error">,
): boolean {
  const state = user.node_sync_state;
  if (!state || state === "synced" || state === "offline") return false;
  if (userSyncInFlight(user)) return false;
  if (user.node_sync_error) return true;
  return state === "failed";
}
