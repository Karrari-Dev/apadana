import { describe, expect, it } from "vitest";
import { DOCUMENTED_ENDPOINTS, getDocumentedEndpoints } from "./endpoints";
import { exampleCreateUser, exampleDeleteUser, type ExampleLang } from "./examples";
import { validateTieredSpeedConfig } from "@/components/speed-tiers/user-tiered-speed-section";

describe("public API documentation", () => {
  it.each(["curl", "python", "javascript", "php"] as ExampleLang[])("documents both required mutation headers in %s", (lang) => {
    expect(exampleCreateUser(lang, "https://panel.example.test")).toContain("Idempotency-Key");
    const deletion = exampleDeleteUser(lang, "https://panel.example.test");
    expect(deletion).toContain("Idempotency-Key");
    expect(deletion).toContain("If-Match");
    expect(deletion).toContain("ETag");
  });

  it("only lists the native disconnect route and distinguishes pending operations", () => {
    expect(DOCUMENTED_ENDPOINTS.some((endpoint) => endpoint.path.includes("{session_id}/disconnect"))).toBe(false);
    expect(DOCUMENTED_ENDPOINTS.find((endpoint) => endpoint.path === "/api/v1/sessions/disconnect")?.response)
      .toMatchObject({ accepted: false, pending: true });
  });

  it("documents admin reseller tiered speed and speed tier presets endpoints", () => {
    const admin = getDocumentedEndpoints({ isReseller: false });
    const createReseller = admin.find((e) => e.method === "POST" && e.path === "/api/v1/resellers");
    expect(createReseller?.body).toMatchObject({ allow_tiered_speed: true, tiered_speed: { enabled: true } });
    expect(admin.some((e) => e.path === "/api/v1/settings/speed-tier-presets" && e.method === "GET")).toBe(true);
    expect(admin.some((e) => e.path === "/api/v1/settings/speed-tier-presets" && e.method === "POST")).toBe(true);
    expect(admin.some((e) => e.path === "/api/v1/settings/speed-tier-presets/{preset_id}" && e.method === "PUT")).toBe(true);
    expect(admin.some((e) => e.path === "/api/v1/settings/speed-tier-presets/{preset_id}" && e.method === "DELETE")).toBe(true);
  });

  it("adapts reseller API docs to hide admin routes and toggle tiered_speed by allowTieredSpeed", () => {
    const resellerBlocked = getDocumentedEndpoints({
      isReseller: true,
      allowTieredSpeed: false,
      allowedProtocols: ["wireguard"],
    });
    expect(resellerBlocked.some((e) => e.path === "/api/v1/resellers")).toBe(false);
    expect(resellerBlocked.some((e) => e.path.startsWith("/api/v1/settings/"))).toBe(false);
    expect(resellerBlocked.some((e) => e.path === "/api/v1/nodes")).toBe(false);
    expect(resellerBlocked.some((e) => e.path === "/api/v1/resellers/me")).toBe(true);
    const blockedCreate = resellerBlocked.find((e) => e.method === "POST" && e.path === "/api/v1/users");
    expect((blockedCreate?.body as Record<string, unknown>).tiered_speed).toBeUndefined();
    expect((blockedCreate?.body as Record<string, unknown>).wireguard_enabled).toBe(true);
    expect((blockedCreate?.body as Record<string, unknown>).openvpn_enabled).toBeUndefined();

    const resellerAllowed = getDocumentedEndpoints({
      isReseller: true,
      allowTieredSpeed: true,
      allowedProtocols: ["openvpn", "wireguard"],
    });
    const allowedCreate = resellerAllowed.find((e) => e.method === "POST" && e.path === "/api/v1/users");
    expect((allowedCreate?.body as Record<string, unknown>).tiered_speed).toMatchObject({ enabled: true });
    expect(((allowedCreate?.body as Record<string, unknown>).tiered_speed as Record<string, unknown>).preset_id).toBeUndefined();
  });

  it("validates strictly decreasing tier speeds and max speed cap on client", () => {
    expect(
      validateTieredSpeedConfig(
        { enabled: true, mode: "gb", window: "24h", tiers: [{ threshold: 5, speed_mbps: 10 }, { threshold: 10, speed_mbps: 10 }] },
        20,
      ),
    ).toBe("non_decreasing_speed");
    expect(
      validateTieredSpeedConfig(
        { enabled: true, mode: "gb", window: "24h", tiers: [{ threshold: 5, speed_mbps: 25 }, { threshold: 10, speed_mbps: 5 }] },
        20,
      ),
    ).toBe("exceeds_max_speed");
    expect(
      validateTieredSpeedConfig(
        { enabled: true, mode: "gb", window: "24h", tiers: [{ threshold: 5, speed_mbps: 15 }, { threshold: 10, speed_mbps: 5 }] },
        20,
      ),
    ).toBeNull();
  });
});
