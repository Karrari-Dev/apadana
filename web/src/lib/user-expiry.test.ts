import { beforeEach, describe, expect, it } from "vitest";

import { setDisplayPrefs } from "./display-time";
import { t } from "./i18n";
import {
  formatUserExpiry,
  fromDateInputValue,
  fromExpiryDays,
  remainingExpiryMs,
  toDateInputValue,
  userExpiryAbsoluteLabel,
} from "./user-expiry";

const NOW = Date.parse("2026-09-02T12:00:00.000Z");

function enT(key: string, vars?: Record<string, string | number>) {
  return t("en", key, vars);
}

function faT(key: string, vars?: Record<string, string | number>) {
  return t("fa", key, vars);
}

describe("reseller expiry helpers", () => {
  beforeEach(() => {
    setDisplayPrefs({ calendar: "gregorian", timezone: "utc", locale: "en" });
  });

  it("converts a calendar date to end of that display-timezone day", () => {
    const iso = fromDateInputValue("2026-12-01");
    expect(iso).toBeTruthy();
    expect(toDateInputValue(iso)).toBe("2026-12-01");
    expect(iso?.startsWith("2026-12-01T23:59:59")).toBe(true);
  });

  it("rejects empty or invalid dates", () => {
    expect(fromDateInputValue("")).toBeNull();
    expect(fromDateInputValue("not-a-date")).toBeNull();
  });

  it("keeps a calendar date comparable as YYYY-MM-DD", () => {
    expect(toDateInputValue("2026-01-15T20:59:59.000Z")).toBe("2026-01-15");
  });

  it("adds whole days from now in the display timezone", () => {
    const iso = fromExpiryDays(10);
    expect(iso).toBeTruthy();
    const expected = new Date();
    expected.setUTCDate(expected.getUTCDate() + 10);
    const y = expected.getUTCFullYear();
    const m = String(expected.getUTCMonth() + 1).padStart(2, "0");
    const d = String(expected.getUTCDate()).padStart(2, "0");
    expect(toDateInputValue(iso)).toBe(`${y}-${m}-${d}`);
  });

  it("rejects out-of-range day counts", () => {
    expect(fromExpiryDays(0)).toBeNull();
    expect(fromExpiryDays(3651)).toBeNull();
    expect(fromExpiryDays(1.5)).toBeNull();
  });
});

describe("formatUserExpiry remaining", () => {
  it("shows whole days when more than 24 hours remain", () => {
    const user = {
      expiry_date: "2026-10-01T12:00:00.000Z",
      expiry_on_first_connect: false,
      expiry_duration_days: null,
    };
    expect(formatUserExpiry(user, enT, NOW)).toBe("29 days");
    expect(formatUserExpiry(user, faT, NOW)).toBe("29 روز");
  });

  it("switches to hours and minutes inside the last day", () => {
    const user = {
      expiry_date: "2026-09-03T01:12:00.000Z",
      expiry_on_first_connect: false,
      expiry_duration_days: null,
    };
    expect(formatUserExpiry(user, enT, NOW)).toBe("13h 12m");
    expect(formatUserExpiry(user, faT, NOW)).toBe("13 ساعت 12 دقیقه");
    expect(
      formatUserExpiry(
        {
          expiry_date: "2026-09-02T17:00:00.000Z",
          expiry_on_first_connect: false,
          expiry_duration_days: null,
        },
        enT,
        NOW,
      ),
    ).toBe("5 hours");
  });

  it("shows minutes only under one hour, and expired when past", () => {
    const soon = {
      expiry_date: "2026-09-02T12:07:00.000Z",
      expiry_on_first_connect: false,
      expiry_duration_days: null,
    };
    const past = {
      expiry_date: "2026-09-01T12:00:00.000Z",
      expiry_on_first_connect: false,
      expiry_duration_days: null,
    };
    expect(formatUserExpiry(soon, enT, NOW)).toBe("7 minutes");
    expect(formatUserExpiry(past, enT, NOW)).toBe("Expired");
    expect(remainingExpiryMs(past, NOW)).toBeLessThan(0);
  });

  it("keeps first-connect and unlimited without a calendar date", () => {
    expect(
      formatUserExpiry(
        { expiry_date: null, expiry_on_first_connect: true, expiry_duration_days: 30 },
        enT,
        NOW,
      ),
    ).toBe("30 days after first connect");
    expect(
      formatUserExpiry(
        { expiry_date: null, expiry_on_first_connect: false, expiry_duration_days: null },
        enT,
        NOW,
      ),
    ).toBe("∞");
    expect(
      userExpiryAbsoluteLabel({
        expiry_date: null,
        expiry_on_first_connect: false,
        expiry_duration_days: null,
      }),
    ).toBeUndefined();
    expect(
      formatUserExpiry(
        { expiry_date: "not-a-date", expiry_on_first_connect: false, expiry_duration_days: null },
        enT,
        NOW,
      ),
    ).toBe("—");
  });
});
