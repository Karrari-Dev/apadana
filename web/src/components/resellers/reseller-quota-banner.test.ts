import { readFileSync } from "node:fs";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ResellerSelfRead } from "@/types/api";
import { t } from "@/lib/i18n";
import { ResellerQuotaBanner } from "./reseller-quota-banner";

const state = vi.hoisted(() => ({ locale: "en" as "en" | "fa", data: null as ResellerSelfRead | null }));
vi.mock("@/hooks/use-reseller-scope", () => ({ useResellerScope: () => ({ me: state.data }) }));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({
  locale: state.locale,
  t: (key: string, vars?: Record<string, string | number>) => t(state.locale, key, vars),
}) }));

const fixture: ResellerSelfRead = {
  username: "quota-fixture",
  max_users: 10,
  traffic_pool_bytes: 10_000_000_000,
  cap_allocation: true,
  expires_at: "2030-01-01T00:00:00Z",
  speed_limit_kbps: 1250,
  allowed_protocols: ["wireguard", "anyconnect"],
  allowed_node_ids: [1, 2],
  stats: { user_count: 7, active_user_count: 3, usage_bytes: 2_500_000_000, allocated_bytes: 7_000_000_000, pool_exceeded: false, unlimited_user_count: 0 },
};

const html = () => renderToStaticMarkup(createElement(ResellerQuotaBanner));
const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

beforeEach(() => {
  state.locale = "en";
  state.data = { ...fixture, stats: { ...fixture.stats } };
});

afterEach(() => { vi.restoreAllMocks(); });

describe("reseller quota sidebar disclosure", () => {
  it("shows elapsed days with Persian digits and retains the exact date on hover", () => {
    vi.spyOn(Date, "now").mockReturnValue(Date.parse("2029-12-21T00:00:00Z"));
    expect(html()).toContain("11 days left");
    expect(html()).toMatch(/<time[^>]*datetime="2030-01-01T00:00:00Z"[^>]*title=/i);
    state.locale = "fa";
    expect(html()).toContain("۱۱ روز باقی‌مانده");
  });

  it("distinguishes a partial day, expiry at the deadline, and unlimited time", () => {
    const clock = vi.spyOn(Date, "now").mockReturnValue(Date.parse("2029-12-31T12:00:00Z"));
    expect(html()).toContain("Less than a day");
    clock.mockReturnValue(Date.parse("2030-01-01T00:00:00Z"));
    expect(html()).toContain("Expired");
    state.data = { ...fixture, expires_at: null };
    expect(html()).toMatch(/>Expiry<.*>Unlimited</);
  });


  it("renders quota in desktop and mobile sidebars, never in page bodies", () => {
    for (const path of ["../layout/sidebar.tsx", "../layout/mobile-nav-drawer.tsx"]) {
      expect(source(path)).toContain("<ResellerQuotaBanner");
    }
    for (const path of ["../../app/dashboard/dashboard-page-content.tsx", "../../app/traffic/traffic-page-content.tsx", "../../app/users/users-page-content.tsx", "../users/go-users-page.tsx"]) {
      expect(source(path)).not.toContain("ResellerQuotaBanner");
    }
  });

  it("shows user count and a usage meter while putting expanded quota information into a collapsed disclosure", () => {
    const markup = html();
    const [summary, detail] = markup.split("</summary>");
    expect(summary).toContain("7/10");
    expect(summary).toMatch(/<progress[^>]*value="25"/);
    expect(summary).toContain("<summary");
    expect(markup).not.toMatch(/<details[^>]* open/);
    expect(summary).toContain("Users");
    expect(summary).toContain("Traffic");
    expect(detail.match(/<dt>/g)).toHaveLength(2);
    expect(detail).toContain(">Expiry<");
    expect(detail).toContain(">Speed<");
    expect(detail).toContain("1.25 Mbps");
    expect(detail).not.toMatch(/WireGuard|Cisco AnyConnect|2 allowed|allocated|remaining/);
  });

  it("does not claim a percentage for an unlimited pool, and never renders a hidden account as zero", () => {
    state.data = { ...fixture, max_users: null, traffic_pool_bytes: null, allowed_node_ids: [], allowed_protocols: [] };
    const markup = html();
    expect(markup).not.toContain("<progress");
    expect(markup).toContain("unlimited pool");
    expect(markup).toContain(t("en", "common.unlimited"));
    state.data = null;
    expect(html()).toBe("");
  });

  it("clamps over-limit progress and marks existing rows without adding warnings", () => {
    state.data = { ...fixture, expired: true, stats: { ...fixture.stats, usage_bytes: 12_000_000_000, allocated_bytes: 10_000_000_000, pool_exceeded: true } };
    const [summary] = html().split("</summary>");
    expect(summary).toMatch(/<progress[^>]*value="100"/);
    expect(summary).toContain('data-quota-limit="true"');
    expect(html()).toContain('data-quota-expired="true"');
    expect(html()).not.toContain("<li");
  });

  it("uses the Users detail-card surface and keeps the native disclosure controls", () => {
    const css = source("./reseller-quota.module.css");
    expect(css).toMatch(/\.card\s*\{[^}]*background:\s*var\(--apd-neo-surface\)/);
    expect(css).toMatch(/\.card\s*\{[^}]*box-shadow:\s*var\(--apd-neo-section-inset\)/);
    expect(css).toMatch(/\.card\[open\]\s*\.title svg\s*\{[^}]*transform:\s*rotate\(180deg\)/);
    expect(css).toMatch(/\.trigger:focus-visible\s*\{[^}]*outline:/);
    expect(html()).toMatch(/<details[^>]*><summary/);
  });

  it("keeps all menu links reachable through a single mobile drawer scroll area", () => {
    const css = source("../layout/sidebar.module.css");
    expect(css).toMatch(/\.mobilePanel \{[^}]*overflow-y: auto/);
    expect(css).toMatch(/\.mobilePanel \.navigation \{[^}]*flex: 0 0 auto;[^}]*overflow: visible/);
  });

  it("uses Persian labels and units without English text", () => {
    state.locale = "fa";
    const markup = html();
    expect(markup).toContain(t("fa", "resellers.quotaTitle"));
    expect(markup).toContain("گیگابایت");
    expect(markup).toContain("مگابیت/ثانیه");
    expect(markup).not.toMatch(/Active users|Usage|Details|\bGB\b|\bMbps\b/);
  });
});
