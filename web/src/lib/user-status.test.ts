import { describe, expect, it } from "vitest";
import {
  getUserDisplayStatus,
  getUserStatusBadgeVariant,
  getUserStatusDotVariant,
  getUserStatusLabelKey,
} from "./user-status";
import type { User } from "@/types/api";

function makeUser(overrides: Partial<User> = {}): User {
  return {
    id: 1,
    username: "u1",
    note: null,
    tags: [],
    openvpn_enabled: true,
    wireguard_enabled: true,
    anyconnect_enabled: false,
    l2tp_ipsec_enabled: false,
    data_limit_bytes: null,
    data_limit_mb: null,
    speed_limit_kbps: null,
    max_connections: null,
    connection_limit_mode: "reject",
    start_date: null,
    expiry_date: null,
    disabled_until: null,
    grace_until: null,
    is_active: true,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    usage_rx_bytes: 0,
    usage_tx_bytes: 0,
    usage_bytes: 0,
    expiry_on_first_connect: false,
    expiry_duration_days: null,
    ...overrides,
  };
}

describe("user-status", () => {
  it("classifies active, disabled, expired, and exhausted users even when auto-disabled", () => {
    const active = getUserDisplayStatus(makeUser({ data_limit_bytes: 1000, usage_bytes: 500 }));
    expect(active).toBe("active");
    expect(getUserStatusDotVariant(active)).toBe("success");
    expect(getUserStatusBadgeVariant(active)).toBe("success");
    expect(getUserStatusLabelKey(active)).toBe("users.status.active");

    const disabled = getUserDisplayStatus(makeUser({ is_active: false, data_limit_bytes: 5000, usage_bytes: 0 }));
    expect(disabled).toBe("disabled");
    expect(getUserStatusDotVariant(disabled)).toBe("muted");
    expect(getUserStatusBadgeVariant(disabled)).toBe("muted");
    expect(getUserStatusLabelKey(disabled)).toBe("users.status.disabled");

    const expired = getUserDisplayStatus(makeUser({ is_active: false, expiry_date: "2020-01-01T00:00:00Z" }));
    expect(expired).toBe("expired");
    expect(getUserStatusDotVariant(expired)).toBe("warning");
    expect(getUserStatusBadgeVariant(expired)).toBe("warning");
    expect(getUserStatusLabelKey(expired)).toBe("users.filters.statusExpired");

    const exhausted = getUserDisplayStatus(makeUser({ is_active: false, data_limit_bytes: 10_000_000, usage_bytes: 12_000_000 }));
    expect(exhausted).toBe("exhausted");
    expect(getUserStatusDotVariant(exhausted)).toBe("danger");
    expect(getUserStatusBadgeVariant(exhausted)).toBe("destructive");
    expect(getUserStatusLabelKey(exhausted)).toBe("users.status.exhausted");
  });
});
