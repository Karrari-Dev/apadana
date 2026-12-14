import { beforeEach, describe, expect, it } from "vitest";

import {
  DEFAULT_LOCALE,
  STORAGE_KEY,
  SUB_DEFAULT_HINT_KEY,
  SUB_STORAGE_KEY,
  getStoredLocale,
  getStoredSubDefaultHint,
  getStoredSubLocale,
  hasStoredSubLocale,
  storeLocale,
  storeSubDefaultHint,
  storeSubLocale,
  t,
} from "./index";
import { en, fa } from "./messages";
import { flattenKeys } from "./messages/index";
import { formatNumber } from "./format";

describe("default locale", () => {
  it("defaults to en (product default)", () => {
    expect(DEFAULT_LOCALE).toBe("en");
  });

  it("getStoredLocale falls back to en outside the browser", () => {
    expect(getStoredLocale()).toBe("en");
  });
});

describe("key parity", () => {
  it("en and fa expose exactly the same dotted keys", () => {
    const enKeys = flattenKeys(en).sort();
    const faKeys = flattenKeys(fa).sort();
    expect(faKeys).toEqual(enKeys);
  });

  it("has more than a handful of keys (sanity check namespaces are populated)", () => {
    expect(flattenKeys(en).length).toBeGreaterThan(50);
  });
});

describe("interpolation", () => {
  it("replaces {{name}} placeholders", () => {
    expect(t("en", "auth.username")).toBe("Username");
  });

  it("interpolates vars into a plain message", () => {
    const withVar = t("en", "settingsGeneral.saved", { count: 1 });
    expect(withVar).toBe(en.settingsGeneral.saved);
  });
});

describe("plural", () => {
  it("picks 'one' when count === 1", () => {
    expect(t("en", "common.itemsSelected", { count: 1 })).toBe("1 item selected");
  });

  it("picks 'other' when count !== 1", () => {
    expect(t("en", "common.itemsSelected", { count: 3 })).toBe("3 items selected");
    expect(t("en", "common.itemsSelected", { count: 0 })).toBe("0 items selected");
  });
});

describe("legacy dual signature", () => {
  it("t(locale, section, key) still resolves the dotted key", () => {
    expect(t("en", "nav", "users")).toBe(t("en", "nav.users"));
    expect(t("fa", "nav", "users")).toBe(t("fa", "nav.users"));
  });
});

describe("customer sub locale storage", () => {
  beforeEach(() => {
    const store = new Map<string, string>();
    const memoryStorage = {
      getItem: (key: string) => store.get(key) ?? null,
      setItem: (key: string, value: string) => {
        store.set(key, value);
      },
      removeItem: (key: string) => {
        store.delete(key);
      },
      clear: () => {
        store.clear();
      },
    };
    Object.defineProperty(globalThis, "window", {
      configurable: true,
      value: { localStorage: memoryStorage },
    });
    Object.defineProperty(globalThis, "localStorage", {
      configurable: true,
      value: memoryStorage,
    });
  });

  it("writes apadana-sub-locale without touching the admin key", () => {
    storeSubLocale("fa");
    expect(localStorage.getItem(SUB_STORAGE_KEY)).toBe("fa");
    expect(localStorage.getItem(STORAGE_KEY)).toBeNull();
    expect(hasStoredSubLocale()).toBe(true);
    expect(getStoredSubLocale()).toBe("fa");
    expect(getStoredLocale()).toBe("en");
  });

  it("stores the panel default hint without treating it as a customer choice", () => {
    storeSubDefaultHint("fa");
    expect(localStorage.getItem(SUB_DEFAULT_HINT_KEY)).toBe("fa");
    expect(hasStoredSubLocale()).toBe(false);
    expect(getStoredSubDefaultHint()).toBe("fa");
    expect(getStoredSubLocale()).toBe("en");
    expect(localStorage.getItem(STORAGE_KEY)).toBeNull();
  });

  it("storeLocale does not write the customer key", () => {
    storeLocale("fa");
    expect(localStorage.getItem(STORAGE_KEY)).toBe("fa");
    expect(hasStoredSubLocale()).toBe(false);
    expect(getStoredSubLocale()).toBe("en");
  });
});

describe("formatNumber", () => {
  it("always renders Latin digits, even for the fa locale", () => {
    expect(formatNumber(1234567, "fa")).toBe("1,234,567");
    expect(formatNumber(1234567, "en")).toBe("1,234,567");
    expect(formatNumber(1234567, "fa")).not.toMatch(/[۰-۹]/);
  });
});
