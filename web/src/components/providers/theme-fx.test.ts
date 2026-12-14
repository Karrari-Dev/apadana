import { describe, expect, it } from "vitest";
import {
  contrastForeground,
  contrastOnSurface,
  hexLuminance,
  parseThemePack,
  THEME_PACK_KIND,
  THEME_PACK_VERSION,
} from "./theme-fx";

describe("accent contrast", () => {
  it("puts dark ink on white and cream fills", () => {
    expect(contrastForeground("#ffffff")).toBe("#1a2130");
    expect(contrastForeground("#f5f0e8")).toBe("#1a2130");
  });

  it("puts white ink on blue and indigo fills", () => {
    expect(contrastForeground("#2e6ff2")).toBe("#ffffff");
    expect(contrastForeground("#6366f1")).toBe("#ffffff");
  });

  it("keeps a saturated accent as text on a light surface", () => {
    expect(contrastOnSurface("#2e6ff2", false)).toBe("#2e6ff2");
  });

  it("does not use white as text on a light surface", () => {
    expect(contrastOnSurface("#ffffff", false)).toBe("#1a2130");
  });

  it("keeps white as text on a dark surface", () => {
    expect(contrastOnSurface("#ffffff", true)).toBe("#ffffff");
  });

  it("does not use near-black as text on a dark surface", () => {
    expect(contrastOnSurface("#1a2130", true)).toBe("#ffffff");
  });

  it("ranks white brighter than navy", () => {
    expect(hexLuminance("#ffffff")).toBeGreaterThan(hexLuminance("#1a2130"));
  });
});

describe("theme pack JSON", () => {
  it("accepts a valid pack and keeps omitted colour keys unset", () => {
    const pack = parseThemePack({
      kind: THEME_PACK_KIND,
      version: THEME_PACK_VERSION,
      light: { accent: "#ff8800", accentGradient: "#7c5cf5" },
      dark: { accent: "#6366f1" },
    });
    expect(pack.light).toEqual({ accent: "#ff8800", accentGradient: "#7c5cf5" });
    expect(pack.dark).toEqual({ accent: "#6366f1" });
    expect("textPrimary" in (pack.light ?? {})).toBe(false);
  });

  it("treats null as a product-default reset", () => {
    const pack = parseThemePack({
      kind: THEME_PACK_KIND,
      version: THEME_PACK_VERSION,
      light: { textPrimary: null, textMuted: null, accent: null, accentGradient: null },
    });
    expect(pack.light).toEqual({
      textPrimary: null,
      textMuted: null,
      accent: null,
      accentGradient: null,
    });
  });

  it("rejects a wrong kind, version, or colour", () => {
    expect(() => parseThemePack({ kind: "other", version: 1 })).toThrow("kind");
    expect(() => parseThemePack({ kind: THEME_PACK_KIND, version: 2 })).toThrow("version");
    expect(() =>
      parseThemePack({ kind: THEME_PACK_KIND, version: 1, light: { accent: "orange" } }),
    ).toThrow("invalid-color");
  });
});
