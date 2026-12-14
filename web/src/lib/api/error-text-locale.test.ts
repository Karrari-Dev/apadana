import { afterEach, describe, expect, it, vi } from "vitest";
const lang = vi.hoisted(() => ({ value: "en" as "en" | "fa" }));
vi.mock("@/lib/i18n", async (load) => ({ ...(await load<typeof import("@/lib/i18n")>()), getStoredLocale: () => lang.value }));
import { apiFetch } from "@/lib/api/client";
import { t } from "@/lib/i18n";

afterEach(() => {
  vi.unstubAllGlobals();
  lang.value = "en";
});

function reply(status: number, statusText: string, body: string) {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(body, { status, statusText, headers: { "content-type": "application/json" } })));
}

describe("an error with no detail is shown in the panel language, not the HTTP reason phrase", () => {
  it.each([
    [500, "Internal Server Error", "{}", "errors.serverError"],
    [502, "Bad Gateway", "not json", "errors.serverError"],
    [400, "Bad Request", "not json", "errors.requestFailed"],
    [404, "Not Found", "{}", "errors.notFound"],
    [403, "Forbidden", "{}", "errors.forbidden"],
  ])("%s %s", async (status, reason, body, key) => {
    for (const locale of ["en", "fa"] as const) {
      lang.value = locale;
      reply(status, reason, body);
      const err = (await apiFetch("/api/v1/users").catch((e: Error) => e)) as Error;
      expect(err.message).toBe(t(locale, key));
      if (locale === "fa") expect(err.message).not.toBe(reason);
    }
  });
  it("a server detail still wins", async () => {
    reply(400, "Bad Request", JSON.stringify({ detail: "L2TP password cannot start with @" }));
    await expect(apiFetch("/api/v1/users", { method: "POST", body: "{}" })).rejects.toThrow("The L2TP password cannot start with @");
  });
});
