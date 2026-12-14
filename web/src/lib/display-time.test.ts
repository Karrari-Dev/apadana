import { describe, expect, it, beforeEach } from "vitest";

import {
  DEFAULT_DISPLAY_PREFS,
  formatInstant,
  formatUtcBucketLabel,
  fromZonedDateInputValue,
  fromZonedDatetimeLocalValue,
  fromZonedExpiryDays,
  parseUtcInstant,
  setDisplayPrefs,
  timezoneSuffix,
  toZonedDateInputValue,
  toZonedDatetimeLocalValue,
} from "./display-time";

const TEHRAN_NOON = "2026-08-31T12:00:00.000Z";

describe("display-time", () => {
  beforeEach(() => {
    setDisplayPrefs({ ...DEFAULT_DISPLAY_PREFS, locale: "en" });
  });

  it("treats naive API stamps as UTC", () => {
    const parsed = parseUtcInstant("2026-08-31T12:00:00");
    expect(parsed.toISOString()).toBe(TEHRAN_NOON);
  });

  it("formats Jalali Tehran with an unambiguous suffix", () => {
    setDisplayPrefs({ calendar: "jalali", timezone: "asia_tehran", locale: "fa" });
    const formatted = formatInstant(TEHRAN_NOON);
    expect(formatted).toContain("1405");
    expect(formatted).toContain("شهریور");
    expect(formatted).toContain("15:30:00");
    expect(formatted.endsWith(" تهران")).toBe(true);
    expect(formatted).not.toMatch(/[۰-۹]/);
  });

  it("parses backend UTC labels used as fallbacks", () => {
    expect(parseUtcInstant("2026-08-31 12:00 UTC").toISOString()).toBe(TEHRAN_NOON);
  });

  it("formats connection times with seconds", () => {
    setDisplayPrefs({ calendar: "gregorian", timezone: "utc", locale: "en" });
    const formatted = formatInstant(TEHRAN_NOON);
    expect(formatted).toContain("12:00:00");
    expect(formatted.endsWith(" UTC")).toBe(true);
  });

  it("round-trips datetime-local in Tehran", () => {
    setDisplayPrefs({ calendar: "jalali", timezone: "asia_tehran", locale: "en" });
    expect(toZonedDatetimeLocalValue(TEHRAN_NOON)).toBe("2026-08-31T15:30:00");
    expect(fromZonedDatetimeLocalValue("2026-08-31T15:30:00")).toBe(TEHRAN_NOON);
  });

  it("maps a calendar date to end of the Tehran day", () => {
    setDisplayPrefs({ calendar: "jalali", timezone: "asia_tehran", locale: "en" });
    const iso = fromZonedDateInputValue("2026-08-31");
    expect(iso).toBeTruthy();
    expect(toZonedDateInputValue(iso)).toBe("2026-08-31");
    expect(iso?.startsWith("2026-08-31T20:29:59")).toBe(true);
  });

  it("adds whole days in the display timezone", () => {
    setDisplayPrefs({ calendar: "gregorian", timezone: "utc", locale: "en" });
    const iso = fromZonedExpiryDays(1);
    expect(iso).toBeTruthy();
    const end = new Date(iso as string);
    expect(end.getUTCHours()).toBe(23);
    expect(end.getUTCMinutes()).toBe(59);
  });

  it("keeps traffic bucket labels on the UTC calendar day", () => {
    setDisplayPrefs({ calendar: "jalali", timezone: "asia_tehran", locale: "fa" });
    const label = formatUtcBucketLabel("2026-08-31", "daily");
    expect(label).toContain("شهریور");
    expect(label).toContain("1405");
    expect(timezoneSuffix()).toBe("تهران");
  });
});
