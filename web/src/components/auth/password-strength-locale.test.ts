import { createElement } from "react";
import { act, create, type ReactTestRenderer, type ReactTestInstance } from "react-test-renderer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { STORAGE_KEY, type Locale } from "@/lib/i18n";
import { I18nProvider, useI18n } from "@/components/providers/i18n-provider";
import { PasswordStrengthField } from "./password-strength-field";

vi.mock("next/navigation", () => ({ usePathname: () => "/setup" }));
let view: ReactTestRenderer | undefined;
let changeLocale: (locale: Locale) => void;
const network = vi.fn();
function LocaleControl() {
  changeLocale = useI18n().setLocale;
  return null;
}
function element(password: string) {
  return createElement(I18nProvider, null,
    createElement("section", null,
      createElement(LocaleControl), createElement(PasswordStrengthField, { password })),
  );
}
function text(node: ReactTestInstance | string): string {
  return typeof node === "string" ? node : node.children.map(text).join("");
}
function content() {
  const labels = view!.root.findAllByType("span").map(text);
  const warnings = view!.root.findAllByType("p").map(text);
  const bars = view!.root.findAll((node) => typeof node.props.style?.width === "string");
  expect(bars).toHaveLength(1);
  return { labels, warnings, width: bars[0].props.style.width };
}
beforeEach(() => {
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  const data = new Map<string, string>([[STORAGE_KEY, "en"]]);
  const localStorage = {
    getItem: (key: string) => data.get(key) ?? null,
    setItem: (key: string, value: string) => { data.set(key, value); },
    removeItem: (key: string) => { data.delete(key); },
  };
  vi.stubGlobal("localStorage", localStorage);
  vi.stubGlobal("window", { localStorage });
  vi.stubGlobal("document", { documentElement: { lang: "en", dir: "ltr" } });
  network.mockReset();
  vi.stubGlobal("fetch", network);
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); });
  view = undefined;
  expect(network).not.toHaveBeenCalled();
  vi.unstubAllGlobals();
});

describe("C13-F02 shared password strength locale", () => {
  for (const sample of [
    { password: "abc", label: "Weak", width: "33%", warning: true },
    { password: "abcD1234", label: "Medium", width: "66%", warning: true },
    { password: "Synthetic-Password-A7!", label: "Strong", width: "100%", warning: false },
  ]) {
    it(`translates the ${sample.label} indicator on a live locale change and preserves its score`, async () => {
      await act(async () => { view = create(element(sample.password)); });
      const english = content();
      expect(english.labels).toEqual(["Password strength", sample.label]);
      expect(english.width).toBe(sample.width);
      expect(english.warnings).toHaveLength(sample.warning ? 1 : 0);
      await act(async () => { changeLocale("fa"); });
      expect(document.documentElement.lang).toBe("fa");
      const persian = content();
      expect(persian.width).toBe(english.width);
      expect(persian.warnings).toHaveLength(english.warnings.length);
      for (const message of [...persian.labels, ...persian.warnings]) {
        expect(message).toMatch(/[\u0600-\u06ff]/);
        expect(message).not.toMatch(/Password strength|Weak|Medium|Strong|Add more characters|Consider a longer password/);
      }
      await act(async () => { changeLocale("en"); });
      expect(content()).toEqual(english);
    });
  }
  it("keeps an empty password hidden before and after a locale change", async () => {
    await act(async () => { view = create(element("")); });
    expect(view!.root.findAllByProps({ "aria-live": "polite" })).toHaveLength(0);
    await act(async () => { changeLocale("fa"); });
    expect(view!.root.findAllByProps({ "aria-live": "polite" })).toHaveLength(0);
    expect(view!.root.findAllByType("span")).toHaveLength(0);
    expect(view!.root.findAllByType("p")).toHaveLength(0);
  });
});
