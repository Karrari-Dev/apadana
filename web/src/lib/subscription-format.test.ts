import { beforeEach, describe, expect, it } from "vitest";

import { t, type Locale } from "@/lib/i18n";
import { setDisplayPrefs } from "@/lib/display-time";
import {
  formatExpirySummary,
  formatLastOnline,
  formatTrafficBreakdown,
} from "@/lib/subscription-format";

function tr(locale: Locale) {
  return (key: string, vars?: Record<string, string | number>) => t(locale, key, vars);
}

describe("formatLastOnline", () => {
  beforeEach(() => {
    setDisplayPrefs({ calendar: "jalali", timezone: "asia_tehran", locale: "fa" });
  });

  it("shows localized online now when the session is live", () => {
    expect(formatLastOnline(null, "en", tr("en"), true)).toBe("Online now");
    expect(formatLastOnline(null, "fa", tr("fa"), true)).toBe("الان آنلاین");
  });

  it("localizes missing retained history without asserting that the user never connected", () => {
    for (const value of [null, undefined, ""]) {
      expect(formatLastOnline(value, "en", tr("en"), false)).toBe("No connection history available");
      expect(formatLastOnline(value, "fa", tr("fa"), false)).toBe("سابقهٔ اتصال در دسترس نیست");
    }
  });

  it("renders last seen in Jalali Tehran with seconds", () => {
    const text = formatLastOnline("2026-08-31T12:00:00Z", "fa", tr("fa"));
    expect(text).toContain("شهریور");
    expect(text).toContain("15:30:00");
    expect(text).toContain("تهران");
  });
});

describe("formatExpirySummary", () => {
  beforeEach(() => {
    setDisplayPrefs({ calendar: "jalali", timezone: "asia_tehran", locale: "fa" });
  });

  it("localizes empty expiry and first-connect pending", () => {
    expect(formatExpirySummary(null, null, "en", tr("en"))).toBe("No expiry");
    expect(formatExpirySummary(null, null, "fa", tr("fa"))).toBe("بدون انقضا");
    expect(formatExpirySummary(null, null, "fa", tr("fa"), "pending")).toBe(
      "از اولین اتصال شروع می‌شود",
    );
  });

  it("uses plural days-left copy", () => {
    const at = "2026-09-02T12:00:00Z";
    const enOne = formatExpirySummary(at, 1, "en", tr("en"));
    const enMany = formatExpirySummary(at, 3, "en", tr("en"));
    expect(enOne.startsWith("1 day left")).toBe(true);
    expect(enMany.startsWith("3 days left")).toBe(true);
    expect(formatExpirySummary(at, 0, "en", tr("en")).startsWith("Expired")).toBe(true);
  });

  it("puts a full Shamsi clock in the expiry line", () => {
    const text = formatExpirySummary("2026-08-31T12:00:00Z", 3, "fa", tr("fa"));
    expect(text).toContain("شهریور");
    expect(text).toContain("15:30:00");
    expect(text).toContain("تهران");
  });
});

describe("formatTrafficBreakdown", () => {
  it("localizes the unlimited suffix", () => {
    const en = formatTrafficBreakdown(0, 0, 0, null, tr("en"));
    const fa = formatTrafficBreakdown(0, 0, 0, null, tr("fa"));
    expect(en.totalLine).toContain("unlimited");
    expect(fa.totalLine).toContain("نامحدود");
    expect(fa.totalLine).not.toContain("unlimited");
  });
});
