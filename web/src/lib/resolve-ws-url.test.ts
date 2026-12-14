import { describe, expect, it, vi } from "vitest";

import { resolveWsUrl } from "./resolve-ws-url";

describe("resolveWsUrl", () => {
  it("uses same-origin with explicit port", () => {
    expect(
      resolveWsUrl("dashboard", { protocol: "http:", hostname: "198.51.100.41", port: "3000" }),
    ).toBe("ws://198.51.100.41:3000/api/v1/realtime/dashboard");
  });

  it("uses wss without port on https", () => {
    expect(
      resolveWsUrl("users", { protocol: "https:", hostname: "panel.example.com", port: "" }),
    ).toBe("wss://panel.example.com/api/v1/realtime/users");
  });

  it("does not force api port 8000 on direct ip", () => {
    const url = resolveWsUrl("sessions", {
      protocol: "http:",
      hostname: "10.0.0.5",
      port: "8080",
    });
    expect(url).toContain(":8080/");
    expect(url).not.toContain(":8000");
  });

  it("honours NEXT_PUBLIC_REALTIME_WS_ORIGIN override on loopback pages", () => {
    vi.stubEnv("NEXT_PUBLIC_REALTIME_WS_ORIGIN", "http://127.0.0.1:8000");
    expect(resolveWsUrl("logs", { protocol: "http:", hostname: "localhost", port: "3000" })).toBe(
      "ws://127.0.0.1:8000/api/v1/realtime/logs",
    );
    vi.unstubAllEnvs();
  });

  it("ignores a loopback WS override when the page is a public host", () => {
    vi.stubEnv("NEXT_PUBLIC_REALTIME_WS_ORIGIN", "http://127.0.0.1:8000");
    expect(
      resolveWsUrl("dashboard", { protocol: "http:", hostname: "198.51.100.115", port: "3000" }),
    ).toBe("ws://198.51.100.115:3000/api/v1/realtime/dashboard");
    vi.unstubAllEnvs();
  });

  it("encodes topic in path", () => {
    expect(
      resolveWsUrl("dashboard", { protocol: "http:", hostname: "localhost", port: "3000" }),
    ).toBe("ws://localhost:3000/api/v1/realtime/dashboard");
  });
});
