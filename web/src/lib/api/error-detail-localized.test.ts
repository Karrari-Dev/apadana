import { afterEach, describe, expect, it, vi } from "vitest";
const lang = vi.hoisted(() => ({ value: "en" as "en" | "fa" }));
vi.mock("@/lib/i18n", async (load) => ({ ...(await load<typeof import("@/lib/i18n")>()), getStoredLocale: () => lang.value }));
import { apiFetch, ApiError } from "@/lib/api/client";
import { t } from "@/lib/i18n";

afterEach(() => {
  vi.unstubAllGlobals();
  lang.value = "en";
});

function reply(status: number, detail: unknown) {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ detail }), { status, headers: { "content-type": "application/json" } })));
}

async function failure(): Promise<ApiError> {
  return (await apiFetch("/api/v1/users", { method: "POST", body: "{}" }).catch((e: unknown) => e)) as ApiError;
}

describe("server error details reach the UI in the panel language", () => {
  it.each([
    [409, "username already taken", "errors.usernameTaken"],
    [409, "port is already in use", "errors.portInUse"],
    [503, "users busy", "errors.busy"],
    [503, "traffic unavailable", "errors.unavailable"],
    [401, "invalid username or password", "auth.invalidCredentials"],
    [401, "two-factor code required", "auth.mfaRequired"],
    [403, "insufficient scope", "errors.forbidden"],
  ])("%s %s", async (status, detail, key) => {
    for (const locale of ["en", "fa"] as const) {
      lang.value = locale;
      reply(status, detail);
      const err = await failure();
      expect(err).toBeInstanceOf(ApiError);
      expect(err.message).toBe(t(locale, key));
      expect(err.code).toBe(detail);
    }
  });

  it.each([
    [400, "some new internal reason", "errors.requestFailed"],
    [500, "pq: connection refused", "errors.serverError"],
    [404, "no such thing here", "errors.notFound"],
  ])("an unknown %s detail falls back to the status text, never raw English", async (status, detail, key) => {
    for (const locale of ["en", "fa"] as const) {
      lang.value = locale;
      reply(status, detail);
      const err = await failure();
      expect(err.message).toBe(t(locale, key));
      expect(err.message).not.toContain(detail);
      expect(err.code).toBe(detail);
    }
  });

  it.each([
    ["is already in use", "errors.portNumberUsed"],
    ["is already assigned to another reseller", "errors.portNumberReseller"],
    ["is reserved for the node API", "errors.portNumberNode"],
    ["could not be reached; check the firewall", "errors.portNumberFirewall"],
  ])("localizes a safe numbered port problem: %s", async (reason, key) => {
    for (const locale of ["en", "fa"] as const) {
      lang.value = locale;
      reply(409, `TCP port 2099 ${reason}`);
      expect((await failure()).message).toBe(t(locale, key, { port: 2099 }));
    }
  });

  it("validation lists keep only known messages", async () => {
    reply(422, [{ msg: "something odd" }]);
    expect((await failure()).message).toBe(t("en", "errors.validation"));
  });

  it("a network failure keeps a stable code in Persian", async () => {
    lang.value = "fa";
    vi.stubGlobal("fetch", vi.fn(async () => { throw new TypeError("Failed to fetch"); }));
    const err = await failure();
    expect(err.status).toBe(0);
    expect(["network", "offline"]).toContain(err.code);
    expect(err.message).toBe(t("fa", err.code === "offline" ? "errors.offline" : "errors.network"));
  });
});
