import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const view = readFileSync(new URL("./mobile-nav-drawer.tsx", import.meta.url), "utf8");
const css = readFileSync(new URL("./sidebar.module.css", import.meta.url), "utf8");

describe("mobile reseller quota footer", () => {
  it("keeps quota above the footer and after the navigation", () => {
    expect(view).toMatch(/<SidebarNavigation[^>]+\/>\s*<div className=\{styles\.mobileFooter\}>\s*\{quota\}\s*<AuthFooter compact \/>/);
  });

  it("pins the footer only when space is available and retains whole drawer scrolling", () => {
    expect(css).toMatch(/\.mobileFooter\s*\{[^}]*flex:\s*0 0 auto;[^}]*margin-block-start:\s*auto;/);
    expect(css).toMatch(/\.mobilePanel\s*\{[^}]*overflow-y:\s*auto;/);
    expect(css).toMatch(/\.mobilePanel \.navigation\s*\{[^}]*overflow:\s*visible;/);
  });
});
