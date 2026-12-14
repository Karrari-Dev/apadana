import { describe, expect, it } from "vitest";

import {
  userSyncHint,
  userSyncHintIsError,
  userSyncInFlight,
  usersHaveInFlightSync,
  usersSyncPollIntervalMs,
} from "@/lib/user-sync-hint";

const t = (key: string) => key;

describe("userSyncHint", () => {
  it("hides the hint once every node is synced", () => {
    expect(userSyncHint({ node_sync_state: "synced", node_sync_error: null }, t)).toBeNull();
    expect(userSyncHint({ node_sync_state: "offline", node_sync_error: null }, t)).toBe("users.sync.nodeOffline");
    expect(userSyncHintIsError({ node_sync_state: "offline", node_sync_error: null })).toBe(false);
    expect(userSyncHint({ node_sync_state: null, node_sync_error: null }, t)).toBeNull();
  });

  it("treats pending/syncing/retry as in-flight work, not an error", () => {
    const pending = { node_sync_state: "pending" as const, node_sync_error: null };
    const syncing = { node_sync_state: "syncing" as const, node_sync_error: null };
    const retry = { node_sync_state: "retry_pending" as const, node_sync_error: "timeout" };
    expect(userSyncHint(pending, t)).toBe("users.sync.pending");
    expect(userSyncHint(syncing, t)).toBe("users.sync.syncing");
    expect(userSyncHint(retry, t)).toBe("users.sync.retry_pending");
    expect(userSyncHintIsError(pending)).toBe(false);
    expect(userSyncHintIsError(syncing)).toBe(false);
    expect(userSyncHintIsError(retry)).toBe(false);
  });

  it("marks failed as an error", () => {
    expect(
      userSyncHintIsError({ node_sync_state: "failed", node_sync_error: null }),
    ).toBe(true);
  });

  it("polls the users list only while a visible row is still in flight", () => {
    const synced = { node_sync_state: "synced" as const };
    const syncing = { node_sync_state: "syncing" as const };
    expect(userSyncInFlight(synced)).toBe(false);
    expect(userSyncInFlight(syncing)).toBe(true);
    expect(usersHaveInFlightSync([synced, syncing])).toBe(true);
    expect(usersHaveInFlightSync([synced])).toBe(false);
    expect(usersSyncPollIntervalMs([syncing], 3000)).toBe(3000);
    expect(usersSyncPollIntervalMs([synced], 3000)).toBe(false);
    expect(usersSyncPollIntervalMs([], 3000)).toBe(false);
  });
});
