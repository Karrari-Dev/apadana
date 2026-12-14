import { readFileSync } from "node:fs";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { AuthFooter, PROJECT_URL } from "@/components/auth/auth-footer";
import { t } from "@/lib/i18n";
import { PANEL_VERSION } from "@/lib/version";

const source = (relativePath: string) => readFileSync(new URL(relativePath, import.meta.url), "utf8");

describe("approved panel UI details", () => {
  it("adds a translated non-personal greeting under the login title", () => {
    expect(t("en", "auth.welcome")).toBe("Welcome to Apadana");
    expect(t("fa", "auth.welcome")).toBe("به آپادانا خوش اومدی");
    expect(source("../login/page.tsx")).toMatch(/<AuthCard titleId="login-title"[^>]+description=\{t\("auth\.welcome"\)\}/);
    expect(source("../setup/page.tsx")).not.toContain('t("auth.welcome")');
  });

  it("uses the same project link and version in both sidebar surfaces", () => {
    const html = renderToStaticMarkup(createElement(AuthFooter, { compact: true }));
    expect(html).toContain(`href="${PROJECT_URL}"`);
    expect(html).toContain(`v${PANEL_VERSION}`);
    expect(source("../../components/layout/sidebar.tsx")).toMatch(/<SidebarNavigation [^>]+>\s*\{quota\}\s*<AuthFooter compact \/>/);
    expect(source("../../components/layout/mobile-nav-drawer.tsx")).toMatch(/<SidebarNavigation [^>]+>\s*<div className=\{styles\.mobileFooter\}>\s*\{quota\}\s*<AuthFooter compact \/>/);
  });

  it("keeps the existing small view sizes and shared filters sizing instead of enforcing a Sessions toolbar minimum", () => {
    const sessions = source("./sessions-page-content.tsx");
    for (const view of ["grid", "table"]) {
      expect(sessions).toContain(`variant={mode === "${view}" ? "secondary" : "ghost"}`);
      expect(sessions).toMatch(new RegExp(`size="sm"\\s+className=\\{styles\\.viewButton\\}\\s+onClick=\\{\\(\\) => setMode\\("${view}"\\)`));
    }
    const css = source("./sessions.module.css");
    expect(css).not.toMatch(/\.viewButton\[[^\]]*aria-pressed/);
    expect(css).toMatch(/\.viewButton:focus-visible\s*\{[^}]*outline: 2px/);
    for (const comparable of [
      source("../nodes/nodes-page-content.tsx"),
      source("../../components/resellers/resellers-page-content.tsx"),
    ]) {
      for (const view of ["grid", "table"]) {
        expect(comparable).toContain(`variant={mode === "${view}" ? "secondary" : "ghost"}`);
      }
    }
    expect(css).not.toMatch(/\.pageActions button|\.toolbar > button|\.content button/);
  });

  it("only adds the inward glow to active Users switch tracks", () => {
    const css = source("../../components/users/users.module.css");
    expect(css).toMatch(/\[aria-checked="true"\][^\n]*\{ --user-switch-track: inset/);
    expect(css).toMatch(/box-shadow: var\(--user-switch-track, var\(--apd-neo-switch-track\)\)/);
    expect(css).not.toMatch(/\[aria-checked="false"\][^\n]*--user-switch-track/);
  });
});
