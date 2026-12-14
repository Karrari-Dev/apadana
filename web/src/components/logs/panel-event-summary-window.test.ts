import { createElement, type ReactNode } from "react";
import { act, create, type ReactTestRenderer, type ReactTestInstance } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { PanelEventSummary } from "@/types/api";

const api = vi.hoisted(() => ({
  events: { list: vi.fn(), summary: vi.fn() },
  audit: { list: vi.fn() },
  traffic: { analytics: vi.fn() },
}));
const admin = vi.hoisted(() => ({ id: 1, username: "fixture", role: "owner", permissions: ["logs.read"] }));
function tr(key: string, vars?: Record<string, string | number>) {
  return vars?.count === undefined ? key : `${key}:${vars.count}`;
}
vi.mock("@/lib/api/endpoints", () => ({
  eventsApi: api.events, auditApi: api.audit, trafficApi: api.traffic,
  apiKeysApi: {}, nodesApi: {}, resellersApi: {}, sessionsApi: {}, settingsApi: {}, systemApi: {}, usersApi: {},
}));
vi.mock("@/components/providers/admin-session-provider", () => ({ useAdminSession: () => admin }));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({ t: tr }) }));
vi.mock("@/components/providers/panel-prefix-provider", () => ({ usePanelPath: () => (path: string) => path }));
vi.mock("@/hooks/use-reseller-scope", () => ({ useResellerScope: () => ({ allowedProtocols: null }) }));
vi.mock("@/hooks/use-live-sessions", () => ({ useLiveSessions: () => ({ data: [], isLoading: false, isError: false }) }));
vi.mock("@/hooks/use-realtime", () => ({ useRealtime: () => ({ status: "online" }) }));
vi.mock("@/hooks/use-clipboard", () => ({ useClipboard: () => ({ copy: vi.fn() }) }));
vi.mock("next/navigation", () => ({ useSearchParams: () => new URLSearchParams() }));
vi.mock("next/link", () => ({ default: "a" }));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock("@/components/ui/badge", () => ({ Badge: "span" }));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/card", () => ({ Card: "section", CardContent: "div", CardHeader: "header", CardTitle: "h2" }));
vi.mock("@/components/ui/input", () => ({ Input: "input" }));
vi.mock("@/components/ui/skeleton", () => ({ Skeleton: "skeleton" }));
vi.mock("@/components/ui/list-filters-menu", () => ({
  ListFiltersMenu: ({ children }: { children: ReactNode }) => children,
  keepFiltersMenuOpen: vi.fn(),
}));
vi.mock("@/components/ui/dropdown-menu", () => ({
  DropdownMenuItem: "div", DropdownMenuLabel: "div", DropdownMenuRadioGroup: "div",
  DropdownMenuRadioItem: "div", DropdownMenuSeparator: "hr",
}));
vi.mock("@/components/enterprise/empty-state", () => ({ EmptyState: () => null }));
vi.mock("@/components/enterprise/error-state", () => ({ ErrorState: () => null }));
vi.mock("@/components/enterprise/realtime-indicator", () => ({ RealtimeIndicator: () => null }));
vi.mock("@/components/logs/support-report-panel", () => ({ SupportReportPanel: () => null }));
vi.mock("@/components/logs/clear-logs-dialog", () => ({ ClearLogsButton: () => null }));
import { prefetchPanelRoute } from "@/lib/panel-prefetch";
import { DashboardPanels } from "@/components/dashboard/dashboard-panels";
import { EventsFeedPanel } from "@/components/logs/events-feed";

type Consumer = "dashboard" | "logs";
let client: QueryClient;
let view: ReactTestRenderer | undefined;
const day: PanelEventSummary = { window_hours: 24, error_count: 1, warn_count: 2, info_count: 3 };
const week: PanelEventSummary = { window_hours: 168, error_count: 7, warn_count: 8, info_count: 9 };
function text(node: ReactTestInstance | string): string {
  return typeof node === "string" ? node : node.children.map(text).join("");
}
async function settleNotifications() {
  for (let i = 0; i < 3; i++) await act(async () => { await new Promise((resolve) => setTimeout(resolve, 0)); });
}
async function mount(consumer: Consumer) {
  await act(async () => {
    view = create(createElement(QueryClientProvider, { client },
      consumer === "dashboard" ? createElement(DashboardPanels) : createElement(EventsFeedPanel)));
  });
  await settleNotifications();
}
function assertSevenDayErrors(consumer: Consumer) {
  if (consumer === "dashboard") {
    const counts = view!.root.findAll((node) => node.type === "span" &&
      node.children.some((child) => typeof child === "string" && child.startsWith("dashboard.panels.errorsCount:")));
    expect(counts).toHaveLength(1);
    expect(text(counts[0])).toBe("dashboard.panels.errorsCount:7");
    expect(view!.root.findAllByType("p").some((node) => text(node).includes("dashboard.panels.last7d"))).toBe(true);
  } else {
    const labels = view!.root.findAll((node) => node.type === "p" && text(node) === "logs.summaryErrors");
    expect(labels).toHaveLength(1);
    const values = labels[0].parent!.findAllByType("p");
    expect(values).toHaveLength(2);
    expect(text(values[0])).toBe("7");
  }
  expect(api.events.summary).toHaveBeenCalledWith(168);
}
beforeEach(() => {
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  vi.resetAllMocks();
  client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
  api.events.list.mockResolvedValue({ items: [], next_cursor: null });
  api.audit.list.mockResolvedValue({ items: [], next_cursor: null });
  api.traffic.analytics.mockResolvedValue({ top_users: [], top_nodes: [] });
  api.events.summary.mockImplementation(async (hours: number) => hours === 24 ? day : week);
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); });
  view = undefined;
  await client.cancelQueries();
  client.clear();
});

describe("C19-F02 warmup summary window identity", () => {
  for (const consumer of ["dashboard", "logs"] as const) {
    it(`${consumer}: a fresh 24-hour warmup cannot masquerade as seven days`, async () => {
      await prefetchPanelRoute(client, "/logs");
      expect(api.events.summary).toHaveBeenCalledExactlyOnceWith(24);
      await mount(consumer);
      assertSevenDayErrors(consumer);
    });
    it(`${consumer}: an in-flight 24-hour warmup cannot capture the seven-day observer`, async () => {
      let resolveDay!: (summary: PanelEventSummary) => void;
      const pendingDay = new Promise<PanelEventSummary>((resolve) => { resolveDay = resolve; });
      api.events.summary.mockImplementation((hours: number) => hours === 24 ? pendingDay : Promise.resolve(week));
      const warmup = prefetchPanelRoute(client, "/logs");
      expect(api.events.summary).toHaveBeenCalledExactlyOnceWith(24);
      await mount(consumer);
      await act(async () => { resolveDay(day); await warmup; });
      await settleNotifications();
      assertSevenDayErrors(consumer);
    });
    it(`${consumer}: preserves the ordinary cold-cache seven-day request`, async () => {
      await mount(consumer);
      assertSevenDayErrors(consumer);
      expect(api.events.summary).toHaveBeenCalledExactlyOnceWith(168);
    });
  }
});
