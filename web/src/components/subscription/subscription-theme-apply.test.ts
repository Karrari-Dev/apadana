import { afterEach, describe, expect, it, vi } from "vitest";
import { paintSubscriptionTheme } from "./subscription-theme-apply";

type Meta = { name: string; dataset: { subTheme?: string }; attrs: Record<string, string>; setAttribute: (key: string, value: string) => void; getAttribute: (key: string) => string | null };

function installDocument() {
  const props = new Map<string, string>();
  const classes = new Set<string>();
  const metas: Meta[] = [];
  const element = {
    classList: {
      add: (...names: string[]) => { for (const name of names) classes.add(name); },
      remove: (...names: string[]) => { for (const name of names) classes.delete(name); },
      contains: (name: string) => classes.has(name),
    },
    style: {
      colorScheme: "",
      setProperty: (name: string, value: string) => { props.set(name, value); },
      removeProperty: (name: string) => { props.delete(name); },
      getPropertyValue: (name: string) => props.get(name) ?? "",
    },
  };
  vi.stubGlobal("document", {
    documentElement: element,
    head: { appendChild: (node: Meta) => { metas.push(node); } },
    createElement: (): Meta => {
      const node: Meta = {
        name: "",
        dataset: {},
        attrs: {},
        setAttribute(key: string, value: string) {
          this.attrs[key] = value;
        },
        getAttribute(key: string) { return this.attrs[key] ?? null; },
      };
      return node;
    },
    querySelector: (selector: string) => selector.includes("theme-color") ? metas[0] ?? null : null,
    querySelectorAll: () => [],
  });
  vi.stubGlobal("window", { localStorage: { getItem: () => null, setItem: () => undefined, removeItem: () => undefined } });
  return { props, classes, metas };
}

const theme = {
  kind: "apadana-theme" as const,
  version: 1 as const,
  light: { accent: "#112233", textPrimary: "#111111" },
  dark: { accent: "#445566", textPrimary: "#eeeeee" },
};

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("subscription theme paint", () => {
  it("applies the requested dark pack while the page class is still light", () => {
    const page = installDocument();
    page.classes.add("light");
    paintSubscriptionTheme(theme, "dark");
    expect(page.classes.has("dark")).toBe(true);
    expect(page.classes.has("light")).toBe(false);
    expect(page.props.get("--foreground")).toBe("#eeeeee");
    expect(page.props.get("--neo-accent-override")).toBe("#445566");
    expect(page.metas[0]?.attrs.content).toBe("#445566");
  });

  it("applies the light pack when the page class is still dark", () => {
    const page = installDocument();
    page.classes.add("dark");
    paintSubscriptionTheme(theme, "light");
    expect(page.classes.has("light")).toBe(true);
    expect(page.classes.has("dark")).toBe(false);
    expect(page.props.get("--foreground")).toBe("#111111");
    expect(page.props.get("--neo-accent-override")).toBe("#112233");
  });
});
