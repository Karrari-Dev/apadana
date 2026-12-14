import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { applyAccent2Color, applyAccentColor, applyMutedTextColor, applyPrimaryTextColor } from "./theme-fx";

let values: Map<string, string>;
beforeEach(() => {
  values = new Map();
  vi.stubGlobal("document", { documentElement: {
    style: { setProperty: (key: string, value: string) => values.set(key, value), removeProperty: (key: string) => values.delete(key) },
    classList: { contains: () => false },
  } });
  vi.stubGlobal("window", { localStorage: { getItem: () => null } });
});
afterEach(() => vi.unstubAllGlobals());

describe("retained theme customization on the redesigned surfaces", () => {
  it("applies and resets custom primary text in both old and new components", () => {
    applyPrimaryTextColor("#123456");
    expect(values.get("--foreground")).toBe("#123456");
    expect(values.get("--neo-text-override")).toBe("#123456");
    applyPrimaryTextColor(null);
    expect(values.has("--foreground")).toBe(false);
    expect(values.has("--neo-text-override")).toBe(false);
  });
  it("keeps secondary text customization and default reset consistent", () => {
    applyMutedTextColor("#657184");
    expect(values.get("--muted-foreground")).toBe("#657184");
    expect(values.get("--neo-muted-override")).toBe("#657184");
    applyMutedTextColor(null);
    expect(values.has("--neo-muted-override")).toBe(false);
  });
  it("uses the existing contrast calculation for a customized active navigation item", () => {
    applyAccentColor("#ffffff");
    expect(values.get("--accent")).toBe("#ffffff");
    expect(values.get("--neo-accent-override")).toBe("#ffffff");
    expect(values.get("--neo-on-accent-override")).toBe(values.get("--accent-foreground"));
    expect(values.get("--neo-on-accent-override")).toBe("#1a2130");
    applyAccentColor(null);
    expect(values.has("--neo-accent-override")).toBe(false);
    expect(values.has("--neo-on-accent-override")).toBe(false);
  });
  it("keeps the optional second accent and its reset working", () => {
    applyAccent2Color("#813192");
    expect(values.get("--neo-accent-2-override")).toBe(values.get("--accent-2"));
    applyAccent2Color(null);
    expect(values.has("--neo-accent-2-override")).toBe(false);
    expect(values.has("--accent-2")).toBe(false);
  });
});
