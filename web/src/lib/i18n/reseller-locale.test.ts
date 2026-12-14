import { afterEach, describe, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import { getStoredLocale, hasStoredSubLocale, readResellerLocale, storeLocale, storeResellerLocale } from "./index";

afterEach(() => { vi.unstubAllGlobals(); });

describe("reseller panel language", () => {
  it("isolates each reseller from other resellers, admin and subscription storage", () => {
    const data = new Map<string, string>();
    vi.stubGlobal("window", { localStorage: {
      getItem: (key: string) => data.get(key) ?? null,
      setItem: (key: string, value: string) => data.set(key, value),
    } });
    storeLocale("en");
    expect(readResellerLocale(31)).toBeNull();
    storeResellerLocale(31, "fa");
    expect(readResellerLocale(31)).toBe("fa");
    expect(readResellerLocale(32)).toBeNull();
    storeResellerLocale(32, "en");
    expect(readResellerLocale(31)).toBe("fa");
    expect(readResellerLocale(32)).toBe("en");
    expect(getStoredLocale()).toBe("en");
    expect(hasStoredSubLocale()).toBe(false);
  });

  it("gives the reseller language ownership of document direction while the scope is mounted", () => {
    const provider = readFileSync(new URL("../../components/providers/i18n-provider.tsx", import.meta.url), "utf8");
    expect(provider).toContain("if (root.dataset?.resellerPanelLocale) return;");
    expect(provider).toContain("root.dataset.resellerPanelLocale = locale");
    expect(provider).toContain("delete root.dataset.resellerPanelLocale");
  });

  it("adds the language selector only to the reseller Settings section", () => {
    const settings = readFileSync(new URL("../../app/settings/settings-page-content.tsx", import.meta.url), "utf8");
    const scoped = settings.split("if (isReseller) {")[1]?.split('defaultValue="general"')[0];
    expect(scoped).toContain("<ResellerLanguageCard");
    const card = readFileSync(new URL("../../components/settings/reseller-language-card.tsx", import.meta.url), "utf8");
    expect(card).toContain('value: "fa"');
    expect(card).toContain('value: "en"');
    expect(card).not.toContain("updateDefaultLocale");
  });
});
