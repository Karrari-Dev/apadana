
import { createElement, type ReactNode } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { User } from "@/types/api";

const api = vi.hoisted(() => ({ user: vi.fn(), assigned: vi.fn(), sessions: vi.fn(), report: vi.fn(), nodes: vi.fn(), summary: vi.fn(), resellerSeries: vi.fn(), resellerAlerts: vi.fn(), resellerProtocols: vi.fn() }));
const transport = vi.hoisted(() => ({ topics: new Map<string, Set<(reason?: string) => void>>(), role: "admin", permissions: [] as string[], t: (key: string) => key }));
vi.mock("@/hooks/use-realtime", async () => {
  const react = await import("react");
  return { useRealtime: (topic: string, tick: (reason?: string) => void, _interval?: number, enabled = true) => {
    const latest = react.useRef(tick); latest.current = tick;
    react.useEffect(() => {
      if (!enabled) return;
      const callback = (reason?: string) => latest.current(reason);
      const listeners = transport.topics.get(topic) ?? new Set();
      transport.topics.set(topic, listeners); listeners.add(callback);
      return () => { listeners.delete(callback); };
    }, [topic, enabled]);
    return { status: "connected" };
  } };
});
vi.mock("@/components/providers/admin-session-provider", () => ({ useAdminSession: () => ({ id: 1, role: transport.role, permissions: transport.permissions }) }));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({ t: transport.t }) }));
vi.mock("@/lib/api/endpoints", () => ({
  usersApi: { get: api.user, listNodes: api.assigned }, sessionsApi: { list: api.sessions },
  trafficApi: { userReport: api.report, summary: api.summary, resellerSeries: api.resellerSeries, resellerAlerts: api.resellerAlerts, resellerProtocols: api.resellerProtocols }, nodesApi: { list: api.nodes }, resellersApi: { meNodes: api.nodes },
}));
vi.mock("next/dynamic", () => ({ default: () => () => null }));
vi.mock("@/hooks/use-live-sessions", () => ({ useOnlineUserIds: () => ({ data: [], isLoading: false, isError: false, refetch: vi.fn() }), useOnlineSessionCounts: () => ({ data: {}, isLoading: false, isError: false, refetch: vi.fn() }) }));
vi.mock("@/components/dashboard/dashboard-panels", () => ({ DashboardPanels: () => null }));
vi.mock("@/components/dashboard/server-panel", () => ({ ServerPanel: () => null }));
vi.mock("@/components/dashboard/openvpn-cert-expiry-banner", () => ({ OpenVpnCertExpiryBanner: () => null }));
vi.mock("@/components/layout/shell-heading", () => ({ ShellHeading: ({ children }: { children: ReactNode }) => children }));
vi.mock("@/components/resellers/reseller-quota-banner", () => ({ ResellerQuotaBanner: () => null }));
vi.mock("@/components/error-boundary", () => ({ ErrorBoundary: ({ children }: { children: ReactNode }) => children }));
vi.mock("@/components/enterprise/page-header", () => ({ PageHeader: "header" }));
vi.mock("@/components/enterprise/realtime-indicator", () => ({ RealtimeIndicator: () => null }));
vi.mock("@/components/enterprise/stat-card", () => ({ StatCard: "output" }));
vi.mock("@/components/enterprise/error-state", () => ({ ErrorState: "output" }));
vi.mock("@/components/navigation/panel-nav-link", () => ({ PanelNavLink: "a" }));
vi.mock("@/components/traffic/traffic-trend-bars", () => ({ TrafficTrendBars: "figure" }));
import { useUserDetail } from "./use-user-detail";
import DashboardPageContent from "@/app/dashboard/dashboard-page-content";

const user: User = {
  id: 1, username: "private-user", note: null, tags: [], openvpn_enabled: true,
  wireguard_enabled: false, anyconnect_enabled: false, l2tp_ipsec_enabled: false,
  data_limit_bytes: null, data_limit_mb: null, speed_limit_kbps: 1000, max_connections: 1,
  connection_limit_mode: "strict", start_date: null, expiry_date: null, disabled_until: null, grace_until: null,
  is_active: true, created_at: "2025-01-01T00:00:00Z", updated_at: "2025-01-01T00:00:00Z",
  usage_rx_bytes: 0, usage_tx_bytes: 0, usage_bytes: 0, expiry_on_first_connect: false, expiry_duration_days: null,
  node_sync_state: "synced",
};
let revision: number;
let client: QueryClient;
let view: ReactTestRenderer | undefined;
function Detail({ paused = false, id = 1 }: { paused?: boolean; id?: number }) {
  const detail = useUserDetail(id, { paused });
  return createElement("output", null, JSON.stringify(detail.userQuery.data));
}
async function flush() {
  for (let turn = 0; turn < 3; turn++) await act(async () => { await new Promise((resolve) => setTimeout(resolve, 0)); });
}
async function mount(element: ReactNode) {
  const activeClient = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
  client = activeClient;
  await act(async () => { view = create(createElement(QueryClientProvider, { client: activeClient }, element)); }); await flush();
}
async function emit(topic: string, reason: string) {
  await act(async () => { for (const callback of transport.topics.get(topic) ?? []) callback(reason); }); await flush();
}
function DashboardWithSessionProjections() {
  useQuery({ queryKey: ["sessions", "online-user-ids", "admin:1"], queryFn: api.sessions, staleTime: Infinity });
  useQuery({ queryKey: ["sessions", "online-counts", "admin:1"], queryFn: api.sessions, staleTime: Infinity });
  return createElement(DashboardPageContent);
}
beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true); vi.resetAllMocks();
  transport.topics.clear(); transport.role = "admin"; transport.permissions = []; revision = 1;
  api.user.mockImplementation(async () => ({ ...user, usage_bytes: revision }));
  api.assigned.mockResolvedValue([]);
  api.sessions.mockImplementation(async () => [{ id: revision }]);
  api.report.mockImplementation(async () => ({ fixture_revision: revision }));
  api.nodes.mockImplementation(async () => [{ id: 7, name: `node-${revision}`, agent_endpoint: "http://192.0.2.1:8090", status: "online" }]);
  api.resellerSeries.mockResolvedValue({ series: [{ period_start: "2026-12-13", bytes_total: 12, bytes_down: 8, bytes_up: 4 }] });
  api.resellerAlerts.mockResolvedValue({ users: [{ id: 8, username: "my-alert-user", reasons: ["expiring"], expires_at: "2026-12-18T00:00:00Z" }] });
  api.resellerProtocols.mockImplementation(async () => ({
    by_protocol: ["openvpn", "wireguard", "anyconnect", "l2tp_ipsec"].map((protocol, index) => ({
      protocol, rx_bytes: revision + index, tx_bytes: revision * 2, total_bytes: revision * 3 + index,
    })),
  }));
  api.summary.mockImplementation(async () => ({ total_users: 1, active_users: 1, total_active_sessions: 0, traffic_today: revision }));
});
afterEach(async () => {
  if (view) await act(async () => view!.unmount());
  view = undefined; client?.clear(); transport.topics.clear(); vi.unstubAllGlobals();
});

describe("P4-E04 named consumer invalidation mappings", () => {
  it("user detail accepts the manager's unnamed network-online full refresh catchup", async () => {
    await mount(createElement(Detail)); revision = 2;
    await act(async () => { for (const callback of transport.topics.get("sessions") ?? []) callback(undefined); });
    await flush();
    expect(client.getQueryData<Array<{ id: number }>>(["sessions", "user", 1])?.[0].id).toBe(2);
    expect(client.getQueryData<User>(["users", 1])?.usage_bytes).toBe(2);
  });
  for (const reason of ["poll", "visibility", undefined]) {
    it(`dashboard online projections accept ${reason ?? "unnamed"} full refresh catchup`, async () => {
      await mount(createElement(DashboardWithSessionProjections)); revision = 2;
      await act(async () => { for (const callback of transport.topics.get("dashboard") ?? []) callback(reason); });
      await flush();
      expect(client.getQueryData<Array<{ id: number }>>(["sessions", "online-user-ids", "admin:1"])?.[0].id).toBe(2);
      expect(client.getQueryData<Array<{ id: number }>>(["sessions", "online-counts", "admin:1"])?.[0].id).toBe(2);
    });
  }
  it("user detail consumes traffic_ingest for both current usage and traffic report", async () => {
    await mount(createElement(Detail)); revision = 2;
    await emit("traffic", "traffic_ingest");
    expect(client.getQueryData<User>(["users", 1])?.usage_bytes).toBe(2);
    expect(client.getQueryData<{ fixture_revision: number }>(["traffic", "user", 1])?.fixture_revision).toBe(2);
  });
  for (const reason of ["poll", "visibility"]) {
    it(`user detail sessions consume ${reason}`, async () => {
      await mount(createElement(Detail)); revision = 2;
      await emit("sessions", reason);
      expect(client.getQueryData<Array<{ id: number }>>(["sessions", "user", 1])?.[0].id).toBe(2);
      expect(client.getQueryData<User>(["users", 1])?.usage_bytes).toBe(2);
    });
    for (const role of ["admin"]) {
      it(`dashboard ${role} nodes consume ${reason}`, async () => {
        transport.role = role; await mount(createElement(DashboardPageContent)); revision = 2;
        await emit("dashboard", reason);
        const nodesKey = role === "reseller" ? ["reseller-nodes"] : ["nodes"];
        expect(client.getQueryData<Array<{ name: string }>>(nodesKey)?.[0].name).toBe("node-2");
        expect(client.getQueryData<{ traffic_today: number }>(["traffic", "summary", `${role}:1`])?.traffic_today).toBe(2);
      });
    }
  }
  it("opens a scoped reseller dashboard without any admin dashboard data reads", async () => {
    transport.role = "reseller";
    await mount(createElement(DashboardPageContent));
    expect(api.nodes).not.toHaveBeenCalled();
    expect(api.summary).toHaveBeenCalledTimes(1);
    const cards = view!.root.findAllByType("output").filter((card) => card.props.title);
    expect(cards.map((card) => card.props.title)).toEqual([
      "dashboard.yourUsers", "dashboard.enabledAccounts", "dashboard.usersOnline", "dashboard.liveSessions",
    ]);
    expect(JSON.stringify(view!.toJSON())).toContain("dashboard.trafficToday");
    expect(api.resellerSeries).toHaveBeenCalledTimes(1);
    expect(api.resellerAlerts).not.toHaveBeenCalled();
    expect(api.resellerProtocols).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(view!.toJSON())).toContain("traffic.byProtocol");
    expect(view!.root.findAllByType("a").map((link) => link.props.href)).toEqual([]);
    expect(view!.root.findByType("figure").props.data[0].bytes_total).toBe(12);
    revision = 2;
    await emit("dashboard", "visibility");
    expect(client.getQueryData<{ traffic_today: number }>(["traffic", "summary", "reseller:1"])?.traffic_today).toBe(2);
    expect(client.getQueryData<{ by_protocol: Array<{ total_bytes: number }> }>(["traffic", "reseller-protocols", "reseller:1"])?.by_protocol[0].total_bytes).toBe(6);

  });
  it("keeps creation out of Overview even for writers and renders all four zero-traffic protocols", async () => {
    transport.role = "reseller"; transport.permissions = ["users.write"];
    api.resellerProtocols.mockResolvedValue({ by_protocol: ["openvpn", "wireguard", "anyconnect", "l2tp_ipsec"].map(
      (protocol) => ({ protocol, rx_bytes: 0, tx_bytes: 0, total_bytes: 0 }),
    ) });
    await mount(createElement(DashboardPageContent));
    expect(view!.root.findAllByType("a").map((link) => link.props.href)).toEqual([]);
    const card = view!.root.findAll((node) => typeof node.type === "string" && node.props["data-reseller-protocol-usage"] === true)[0];
    expect(card.findAllByType("li")).toHaveLength(4);
    expect(JSON.stringify(view!.toJSON())).not.toContain("dashboard.resellerAlerts");
  });
  it("preserves ordinary session, users and dashboard node event refreshes", async () => {
    await mount(createElement(Detail)); revision = 2;
    await emit("sessions", "session_connect");
    expect(client.getQueryData<Array<{ id: number }>>(["sessions", "user", 1])?.[0].id).toBe(2);
    revision = 3; await emit("users", "users_changed");
    expect(client.getQueryData<User>(["users", 1])?.usage_bytes).toBe(3);
    await act(async () => view!.unmount()); view = undefined; client.clear(); transport.topics.clear();
    await mount(createElement(DashboardPageContent)); revision = 4;
    await emit("dashboard", "node_changed");
    expect(client.getQueryData<Array<{ name: string }>>(["nodes"])?.[0].name).toBe("node-4");
  });
  for (const reason of ["tick", "connected"]) {
    it(`keeps ${reason} passive in all named consumers`, async () => {
      await mount(createElement(Detail)); const calls = [api.user.mock.calls.length, api.sessions.mock.calls.length, api.report.mock.calls.length];
      revision = 2; await emit("users", reason); await emit("sessions", reason); await emit("traffic", reason);
      expect([api.user.mock.calls.length, api.sessions.mock.calls.length, api.report.mock.calls.length]).toEqual(calls);
      await act(async () => view!.unmount()); view = undefined; client.clear(); transport.topics.clear();
      await mount(createElement(DashboardPageContent)); const nodeCalls = api.nodes.mock.calls.length;
      await emit("dashboard", reason); expect(api.nodes).toHaveBeenCalledTimes(nodeCalls);
    });
  }
  it("keeps paused and invalid-user subscriptions inactive", async () => {
    await mount(createElement(Detail, { paused: true }));
    const calls = api.user.mock.calls.length;
    await emit("traffic", "traffic_ingest"); await emit("sessions", "poll");
    expect(api.user).toHaveBeenCalledTimes(calls);
    await act(async () => view!.unmount()); view = undefined; client.clear(); transport.topics.clear();
    api.user.mockClear(); await mount(createElement(Detail, { id: 0 }));
    await emit("traffic", "traffic_ingest"); await emit("sessions", "visibility");
    expect(api.user).not.toHaveBeenCalled();
  });
});
