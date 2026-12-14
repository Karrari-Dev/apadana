import { describe, expect, it } from "vitest";

import { isNavItemActive } from "@/lib/nav-active";
import {
  isReservedPanelRoot,
  normalizePanelPrefix,
  panelPath,
  prefixFromPathname,
  stripPanelPrefix,
} from "@/lib/panel-path";

describe("panelPath prefix", () => {
  it("builds prefixed login path", () => {
    expect(panelPath("/login/", "kako")).toBe("/kako/login/");
  });

  it("builds prefixed dashboard path", () => {
    expect(panelPath("/dashboard/", "kako")).toBe("/kako/dashboard/");
  });

  it("is idempotent when route already includes prefix", () => {
    expect(panelPath("/kako/login/", "kako")).toBe("/kako/login/");
  });
});

describe("admin route roots", () => {
  it("does not treat API docs or API keys as a panel path prefix", () => {
    expect(isReservedPanelRoot("api-docs")).toBe(true);
    expect(isReservedPanelRoot("api-keys")).toBe(true);
    expect(prefixFromPathname("/api-docs")).toBe("");
    expect(prefixFromPathname("/api-docs/")).toBe("");
    expect(prefixFromPathname("/api-keys")).toBe("");
    expect(normalizePanelPrefix("api-docs")).toBe("");
    expect(stripPanelPrefix("/api-docs", "api-docs")).toBe("/api-docs");
  });

  it("still reads a real custom prefix in front of API docs", () => {
    expect(prefixFromPathname("/kako/api-docs")).toBe("kako");
    expect(stripPanelPrefix("/kako/api-docs", "kako")).toBe("/api-docs");
  });
});

describe("sidebar active item", () => {
  it("lights API docs on that page, not dashboard", () => {
    expect(isNavItemActive("/api-docs", "/api-docs")).toBe(true);
    expect(isNavItemActive("/api-docs", "/dashboard")).toBe(false);
    expect(isNavItemActive("/api-keys", "/api-keys")).toBe(true);
    expect(isNavItemActive("/api-keys", "/dashboard")).toBe(false);
    expect(isNavItemActive("/", "/dashboard")).toBe(true);
  });
});


describe("panelPath prefix", () => {
  it("builds prefixed login path", () => {
    expect(panelPath("/login/", "kako")).toBe("/kako/login/");
  });

  it("builds prefixed dashboard path", () => {
    expect(panelPath("/dashboard/", "kako")).toBe("/kako/dashboard/");
  });

  it("is idempotent when route already includes prefix", () => {
    expect(panelPath("/kako/login/", "kako")).toBe("/kako/login/");
  });
});
