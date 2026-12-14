import { afterEach, describe, expect, it, vi } from "vitest";
const lang = vi.hoisted(() => ({ value: "en" as "en" | "fa" }));
vi.mock("@/lib/i18n", async (load) => ({ ...(await load<typeof import("@/lib/i18n")>()), getStoredLocale: () => lang.value }));
import { bulkText } from "@/lib/bulk-chunks";
import { t } from "@/lib/i18n";

afterEach(() => {
  lang.value = "en";
});

describe("bulk job errors and warnings are shown in the panel language", () => {
  it.each([
    ["user not found", "errors.notFound"],
    ["address pool exhausted", "errors.poolExhausted"],
    ["reseller limit reached", "errors.resellerLimit"],
    ["user storage failed", "errors.userStorageFailed"],
    ["not acknowledged", "errors.notAcknowledged"],
    ["Panel accounts removed; retained VPN cleanup queued", "users.toasts.cleanupQueued"],
    ["something the panel never sends", "errors.unknown"],
  ])("%s", (message, key) => {
    for (const locale of ["en", "fa"] as const) {
      lang.value = locale;
      expect(bulkText(message)).toBe(t(locale, key));
    }
  });

  it("keeps the user name of a disabled-account warning", () => {
    lang.value = "fa";
    const text = bulkText("ali_1: expiry extended but account stays disabled (data limit exceeded)");
    expect(text).toBe(t("fa", "users.toasts.expiryStillDisabled", { name: "ali_1" }));
    expect(text).toContain("ali_1");
    expect(text).not.toContain("data limit exceeded");
  });
});
