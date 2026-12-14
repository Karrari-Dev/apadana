import { createElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { TrafficPeriodPoint } from "@/types/api";

const demo = vi.hoisted(() => ({
  role: "admin",
  search: "",
  range: "",
  data: {
    summary: {
      total_users: 0, active_users: 0, total_active_sessions: 0, total_bytes: 0,
      total_rx_bytes: 0, total_tx_bytes: 0, traffic_today: 0, traffic_month: 0,
      live_session_bytes: 0, live_by_protocol: [],
    },
    series: [],
    top_users: [],
    top_nodes: [],
    by_protocol: [],
    period_totals: {
      panel_history: { bytes_total: 2500, bytes_up: 1000, bytes_down: 1500 },
      current_accounts: { bytes_total: 0, bytes_up: 0, bytes_down: 0 },
    },
    panel_history_series: [{ period_start: "2025-01-01", bytes_total: 2500, bytes_up: 1000, bytes_down: 1500 }],
  },
}));

vi.mock("next/navigation", () => ({ useSearchParams: () => new URLSearchParams(demo.search) }));
vi.mock("@tanstack/react-query", () => ({
  useQuery: ({ queryKey }: { queryKey: string[] }) => {
    demo.range = queryKey[2];
    return { data: demo.data };
  },
  useQueryClient: () => ({}),
}));
vi.mock("@/hooks/use-realtime", () => ({ useRealtime: () => ({ status: "live" }) }));
vi.mock("@/hooks/use-reseller-scope", () => ({ useResellerScope: () => ({ allowedProtocols: undefined }) }));
vi.mock("@/components/providers/admin-session-provider", () => ({ useAdminSession: () => ({ id: 1, role: demo.role }) }));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({ t: (key: string) => key }) }));
vi.mock("@/components/resellers/reseller-quota-banner", () => ({ ResellerQuotaBanner: () => null }));
vi.mock("@/components/enterprise/realtime-indicator", () => ({ RealtimeIndicator: () => null }));
vi.mock("@/components/ui/tabs", () => ({
  Tabs: ({ children }: { children: ReactNode }) => createElement("div", null, children),
  TabsList: ({ children }: { children: ReactNode }) => createElement("div", null, children),
  TabsTrigger: ({ children }: { children: ReactNode }) => createElement("span", null, children),
}));
vi.mock("@/components/traffic/traffic-trend-bars", () => ({
  TrafficTrendBars: ({ data }: { data: TrafficPeriodPoint[] }) => createElement("div", {
    "data-history-chart-total": data.reduce((sum, point) => sum + point.bytes_total, 0),
  }),
}));
vi.mock("@/components/traffic/traffic-rank-board", () => ({ TrafficRankBoard: () => null }));
vi.mock("@/components/traffic/traffic-protocol-panel", () => ({ TrafficProtocolPanel: () => null }));

import TrafficPageContent from "./traffic-page-content";

describe("panel history and existing accounts", () => {
  it.each(["admin", "reseller"])("restores a valid range on load for %s and defaults invalid values to daily", (role) => {
    demo.role = role;
    try {
      demo.search = "range=monthly";
      renderToStaticMarkup(createElement(TrafficPageContent));
      expect(demo.range).toBe("monthly");
      demo.search = "range=other";
      renderToStaticMarkup(createElement(TrafficPageContent));
      expect(demo.range).toBe("daily");
    } finally { demo.search = ""; }
  });

  it("uses the historical chart for admins even when the current total is zero", () => {
    demo.role = "admin";
    const html = renderToStaticMarkup(createElement(TrafficPageContent));
    expect(html).toContain("traffic.panelHistoryPeriod");
    expect(html).toContain("traffic.currentAccountsPeriod");
    expect(html).toContain('data-history-chart-total="2500"');
  });

  it("does not render a panel-wide history supplied to a reseller page", () => {
    demo.role = "reseller";
    const html = renderToStaticMarkup(createElement(TrafficPageContent));
    expect(html).not.toContain("traffic.panelHistoryPeriod");
    expect(html).toContain('data-history-chart-total="0"');
  });
});
