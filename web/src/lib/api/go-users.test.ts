import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
const mocks = vi.hoisted(() => ({ fetch: vi.fn(), actor: { id: 1, role: "admin" } }));
vi.mock("@/lib/auth/session", () => ({ getStoredAdmin: () => mocks.actor }));
vi.mock("@/lib/api/client", () => ({
  apiFetch: mocks.fetch,
  apiText: (key: string) => key,
  ApiError: class extends Error { constructor(message: string, public status: number) { super(message); } },
}));
import { ApiError } from "@/lib/api/client";
import { decodeGoUser, goUsersApi, goUserExpiry, goExpiryUnchanged } from "./go-users";
import { inferExpiryType } from "@/lib/user-expiry";

function wire(overrides: Record<string, unknown> = {}) {
  return { id: 1, username: "fixture_wg", revision: 3, node_ids: [1], tags: [], note: null,
    wireguard_enabled: true, openvpn_enabled: false, anyconnect_enabled: false, l2tp_ipsec_enabled: false,
    data_limit_bytes: null, speed_limit_kbps: null, max_connections: null, connection_limit_mode: "unlimited",
    expiry_type: "none", expiry_days: null, expiry_date: null, is_active: true, deleted: false,
    created_at: "2026-11-10T00:00:00Z", updated_at: "2026-11-10T00:00:00Z",
    wireguard_usage: { state: "unknown", upload_bytes: null, download_bytes: null, accounted_at: null },
    wireguard_sync: [{ node_id: 1, state: "configured", generation: 1, desired_revision: 1, acknowledged_at: "2026-11-10T00:00:00Z" }],
    ...overrides,
  } as Parameters<typeof decodeGoUser>[0];
}
beforeEach(() => { mocks.fetch.mockReset(); mocks.actor.id += 1; });
afterEach(() => vi.unstubAllGlobals());
describe("Go users real API boundary", () => {
  it("keeps unknown accounting nullable and never derives online from an ACK", () => {
    const u = decodeGoUser(wire());
    expect(u.usage_bytes).toBeNull(); expect(u.usage_rx_bytes).toBeNull(); expect(u.usage_tx_bytes).toBeNull();
    expect(u).not.toHaveProperty("is_online"); expect(u).not.toHaveProperty("active_sessions");
  });
  it("preserves proven zero rather than treating it as unknown", () => {
    const u = decodeGoUser(wire({ wireguard_usage: { state: "accounted", upload_bytes: 0, download_bytes: 0, accounted_at: "2026-11-10T00:00:00Z" } }));
    expect(u.usage_bytes).toBe(0);
  });
  it.each(["duration_days", "first_connection"] as const)("keeps actual %s policy when the effective deadline is unknown", (expiry_type) => {
    const user = decodeGoUser(wire({ expiry_type, expiry_days: 30, expiry_date: null }));
    expect(inferExpiryType(user)).toBe(expiry_type); expect(user.expiry_days).toBe(30);
  });
  it("maps download/upload in their actual direction", () => {
    const u = decodeGoUser(wire({ wireguard_usage: { state: "accounted", upload_bytes: 11, download_bytes: 29, accounted_at: "2026-11-10T00:00:00Z" } }));
    expect([u.usage_rx_bytes, u.usage_tx_bytes, u.usage_bytes]).toEqual([29, 11, 40]);
  });
  it("preserves the known amount and the gap state without inventing missing traffic", () => {
    const u = decodeGoUser(wire({ wireguard_usage: { state: "accounting_gap", upload_bytes: 11, download_bytes: 29, accounted_at: null } }));
    expect([u.usage_rx_bytes, u.usage_tx_bytes, u.usage_bytes]).toEqual([29, 11, 40]);
    expect(u.wireguard_usage.state).toBe("accounting_gap");
  });
  it.each([-1, NaN, Number.MAX_SAFE_INTEGER + 1])("keeps invalid gap accounting nullable (%s)", (upload_bytes) => {
    const u = decodeGoUser(wire({ wireguard_usage: { state: "accounting_gap", upload_bytes, download_bytes: 29, accounted_at: null } }));
    expect(u.usage_bytes).toBeNull(); expect(u.usage_tx_bytes).toBeNull();
  });
  it("does not round unsafe totals into apparently exact accounting", () => {
    expect(decodeGoUser(wire({ wireguard_usage: { state: "accounted", upload_bytes: Number.MAX_SAFE_INTEGER, download_bytes: 1, accounted_at: null } })).usage_bytes).toBeNull();
  });
  it.each([0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1])("rejects malformed public revision %s", (revision) => {
    expect(() => decodeGoUser(wire({ revision }))).toThrow("errors.invalidResponse");
  });
  it("uses bounded offset pagination and literal search escaping", async () => {
    mocks.fetch.mockResolvedValue({ items: [wire()], total_count: 1 });
    const page = await goUsersApi.list({ limit: 500, offset: 50, username: "a&b" });
    expect(mocks.fetch.mock.calls[0][0]).toBe("/users?limit=200&offset=50&username=a%26b");
    expect(page.items[0].revision).toBe(3);
  });
  it("passes the ownership scope before paging and keeps other list callers unchanged", async () => {
    mocks.fetch.mockResolvedValue({ items: [wire({ reseller_owner: "ExactShop" })], total_count: 7 });
    const page = await goUsersApi.list({ limit: 1, offset: 2, owner: "all" });
    expect(mocks.fetch.mock.calls[0][0]).toBe("/users?limit=1&offset=2&owner=all");
    expect(page.total_count).toBe(7);
    expect(page.items[0].reseller_owner).toBe("ExactShop");
    await goUsersApi.list({ limit: 1 });
    expect(mocks.fetch.mock.calls[1][0]).toBe("/users?limit=1");
  });
  it("sends strong current If-Match and canonical operation UUID", async () => {
    mocks.fetch.mockResolvedValue(wire({ revision: 4, accepted: true }));
    await goUsersApi.update(decodeGoUser(wire()), { is_active: false });
    const init = mocks.fetch.mock.calls[0][1];
    expect(init.headers["If-Match"]).toBe('"3"');
    expect(init.headers["Idempotency-Key"]).toMatch(/^[0-9a-f]{8}-[0-9a-f-]{27}$/);
    expect(JSON.parse(init.body)).toEqual({ is_active: false });
  });
  it("creates on HTTP without randomUUID and retains the secure operation after an uncertain response", async () => {
    const getRandomValues = vi.fn((bytes: Uint8Array) => bytes.fill(255));
    vi.stubGlobal("crypto", { getRandomValues });
    mocks.fetch.mockRejectedValueOnce(new ApiError("network", 0)).mockResolvedValueOnce(wire());
    const payload = { username: "http_fixture", node_ids: [1], wireguard_enabled: true };
    await expect(goUsersApi.create(payload)).rejects.toThrow("network");
    await goUsersApi.create(payload);
    const first = mocks.fetch.mock.calls[0];
    expect(first[0]).toBe("/users");
    expect(first[1].method).toBe("POST");
    expect(first[1].headers["Idempotency-Key"]).toBe("ffffffff-ffff-4fff-bfff-ffffffffffff");
    expect(first[1].headers).toEqual(mocks.fetch.mock.calls[1][1].headers);
    expect(getRandomValues).toHaveBeenCalledOnce();
  });
  it("reuses exact operation and original revision after an uncertain result", async () => {
    mocks.fetch.mockRejectedValueOnce(new ApiError("network", 0)).mockResolvedValueOnce(wire({ revision: 4 }));
    await expect(goUsersApi.update(decodeGoUser(wire()), { is_active: false })).rejects.toThrow("network");
    await goUsersApi.update(decodeGoUser(wire({ revision: 8 })), { is_active: false });
    expect(mocks.fetch.mock.calls[0][1].headers).toEqual(mocks.fetch.mock.calls[1][1].headers);
    expect(mocks.fetch.mock.calls[1][1].headers["If-Match"]).toBe('"3"');
  });
  it("clears completed operation so a later independent action gets a new UUID", async () => {
    mocks.fetch.mockResolvedValue(wire({ revision: 4 })); const u = decodeGoUser(wire());
    await goUsersApi.update(u, { is_active: false }); await goUsersApi.update(u, { is_active: false });
    expect(mocks.fetch.mock.calls[0][1].headers["Idempotency-Key"]).not.toBe(mocks.fetch.mock.calls[1][1].headers["Idempotency-Key"]);
  });
  it("does not reuse an uncertain previous actor's operation", async () => {
    const u = decodeGoUser(wire()); mocks.fetch.mockRejectedValueOnce(new ApiError("unavailable", 503)).mockResolvedValueOnce(wire());
    await expect(goUsersApi.update(u, { is_active: false })).rejects.toThrow(); mocks.actor.id += 1;
    await goUsersApi.update(u, { is_active: false });
    expect(mocks.fetch.mock.calls[0][1].headers["Idempotency-Key"]).not.toBe(mocks.fetch.mock.calls[1][1].headers["Idempotency-Key"]);
  });
  it("resets usage against the account revision without a body", async () => {
    mocks.fetch.mockResolvedValue(wire({ revision: 4 }));
    await goUsersApi.reset(decodeGoUser(wire()));
    const [target, init] = mocks.fetch.mock.calls[0];
    expect(target).toBe("/users/1/usage/reset");
    expect(init.method).toBe("POST");
    expect(init.headers["If-Match"]).toBe('"3"');
    expect(init).not.toHaveProperty("body");
  });
  it("deletes without sending a made-up empty JSON body", async () => {
    mocks.fetch.mockResolvedValue(wire({ deleted: true })); await goUsersApi.delete(decodeGoUser(wire()));
    expect(mocks.fetch.mock.calls[0][1].method).toBe("DELETE"); expect(mocks.fetch.mock.calls[0][1]).not.toHaveProperty("body");
  });
  it("retries initial creation with exact revisions and retains identity after an uncertain result", async () => {
    const user = decodeGoUser(wire({ wireguard_sync: [{ node_id: 1, state: "create_failed", generation: 2, desired_revision: 7, acknowledged_at: null }] }));
    mocks.fetch.mockRejectedValueOnce(new ApiError("network", 0)).mockResolvedValueOnce(wire({ accepted: true }));
    await expect(goUsersApi.retry(user, 1, 2, 7)).rejects.toThrow("network");
    const result = await goUsersApi.retry(user, 1, 2, 7);
    const [target, init] = mocks.fetch.mock.calls[0];
    expect(target).toBe("/users/1/wireguard/retry"); expect(init.method).toBe("POST");
    expect(init.headers["If-Match"]).toBe('"3"');
    expect(init.headers["Idempotency-Key"]).toMatch(/^[0-9a-f]{8}-[0-9a-f-]{27}$/);
    expect(JSON.parse(init.body)).toEqual({ node_id: 1, expected_generation: 2, expected_peer_revision: 7 });
    expect(mocks.fetch.mock.calls[1][1]).toEqual(init);
    expect(result.accepted).toBe(true);
  });
  it("rekeys against the exact account, generation and peer-command revisions", async () => {
    mocks.fetch.mockResolvedValue(wire({ revision: 4 }));
    await goUsersApi.rekey(decodeGoUser(wire()), 1, 2, 7);
    const [target, init] = mocks.fetch.mock.calls[0];
    expect(target).toBe("/users/1/wireguard/rekey"); expect(init.headers["If-Match"]).toBe('"3"');
    expect(JSON.parse(init.body)).toEqual({ node_id: 1, expected_generation: 2, expected_peer_revision: 7 });
  });
});

describe("Go expiry projection", () => {
  it("uses the resolved first-use deadline for display without changing desired edit fields", () => {
    const user = decodeGoUser(wire({ expiry_type: "first_connection", expiry_days: 30, expiry_date: null,
      wireguard_policy: { state: "resolved", expiry_mode: "first_connection", first_observed_at: "2026-11-10T10:00:00Z", effective_expires_at: "2026-12-10T10:00:00Z" } }));
    expect(goUserExpiry(user)).toEqual({ state: "resolved", effectiveExpiresAt: "2026-12-10T10:00:00Z", firstObservedAt: "2026-11-10T10:00:00Z" });
    expect(user.expiry_date).toBeNull(); expect(inferExpiryType(user)).toBe("first_connection"); expect(user.expiry_days).toBe(30);
  });
  it("keeps waiting, absent, inconsistent and malformed projections distinct from a running clock", () => {
    const waiting = { state: "waiting_first_use", expiry_mode: "first_connection", first_observed_at: null, effective_expires_at: null };
    const user = (policy: unknown) => decodeGoUser(wire({ expiry_type: "first_connection", expiry_days: 30, wireguard_policy: policy }));
    expect(goUserExpiry(user(waiting))).toEqual({ state: "waiting_first_use" });
    expect(goUserExpiry(user(null))).toEqual({ state: "unknown" });
    expect(goUserExpiry(user({ ...waiting, state: "resolved", first_observed_at: "invalid", effective_expires_at: "invalid" }))).toEqual({ state: "unknown" });
    expect(goUserExpiry(user({ ...waiting, expiry_mode: "none", state: "unlimited" }))).toEqual({ state: "unknown" });
  });
  it("shows unlimited only from an actual matching unlimited projection", () => {
    const raw = { state: "unlimited", expiry_mode: "none", first_observed_at: null, effective_expires_at: null };
    expect(goUserExpiry(decodeGoUser(wire({ wireguard_policy: raw })))).toEqual({ state: "unlimited" });
    expect(goUserExpiry(decodeGoUser(wire({ wireguard_policy: null })))).toEqual({ state: "unknown" });
    expect(goUserExpiry(decodeGoUser(wire({ wireguard_policy: { ...raw, effective_expires_at: "2026-12-10T10:00:00Z" } })))).toEqual({ state: "unknown" });
  });
});

describe("Go edit expiry suppression", () => {
  const fixed = { expiry_type: "fixed" as const, expiry_days: null, expiry_date: "2026-12-01T12:00:00Z" };
  it("sends fixed-to-fixed date changes even when both day counts are null", () => {
    expect(goExpiryUnchanged(fixed, { ...fixed, expiry_date: "2026-12-02T12:00:00Z" })).toBe(false);
    expect(goExpiryUnchanged(fixed, { ...fixed, expiry_date: "2026-12-01T12:00:00.000Z" })).toBe(true);
  });
  it("never suppresses a policy mode change with the same date", () => {
    expect(goExpiryUnchanged({ ...fixed, expiry_type: "duration_days" }, fixed)).toBe(false);
  });
  it("preserves an unchanged duration while sending duration edits", () => {
    const duration = { expiry_type: "duration_days" as const, expiry_days: 30, expiry_date: null };
    expect(goExpiryUnchanged(duration, duration)).toBe(true);
    expect(goExpiryUnchanged(duration, { ...duration, expiry_days: 31 })).toBe(false);
    expect(goExpiryUnchanged({ ...duration, expiry_type: "none" }, { expiry_type: "none", expiry_days: null })).toBe(true);
  });
});
