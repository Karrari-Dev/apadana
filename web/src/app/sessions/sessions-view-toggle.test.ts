import { readFileSync } from "node:fs";
import { createElement, type ReactNode } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AdminSession } from "@/types/api";
const io = vi.hoisted(() => ({ list: vi.fn(), disconnect: vi.fn(), nodes: vi.fn(), history: vi.fn() }));
const actor = vi.hoisted(() => ({ id: 7, role: "admin", permissions: ["users.write"], locale: "en" as "en" | "fa" }));
const route = vi.hoisted(() => ({ path: (path: string) => path }));
vi.mock("@/lib/api/endpoints", () => ({ sessionsApi: { listPage: io.list, disconnect: io.disconnect }, nodesApi: { list: io.nodes } }));
vi.mock("@/lib/api/client", () => ({ ApiError: class ApiError extends Error {} }));
vi.mock("@/lib/auth/session", () => ({ getStoredAdmin: () => actor }));
vi.mock("@/components/providers/admin-session-provider", () => ({ useAdminSession: () => actor }));
vi.mock("@/components/providers/i18n-provider", async () => {
  const { t } = await import("@/lib/i18n");
  const translate = (key: string, vars?: Record<string, string | number>) => t(actor.locale, key, vars);
  return { useI18n: () => ({ locale: actor.locale, t: translate }) };
});
vi.mock("@/components/providers/panel-prefix-provider", () => ({ usePanelPath: () => route.path }));
vi.mock("@/hooks/use-reseller-scope", () => ({ useResellerScope: () => ({ allowedProtocols: null, isReseller: false, scopeReady: true }) }));
vi.mock("@/hooks/use-realtime", () => ({ useRealtime: () => ({ status: "online" }) }));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn(), message: vi.fn() } }));
vi.mock("@/components/enterprise/offset-pagination", () => ({ OffsetPagination: () => null }));
vi.mock("@/components/enterprise/realtime-indicator", () => ({ RealtimeIndicator: () => null }));
vi.mock("@/components/layout/shell-heading", () => ({ ShellHeading: ({ children }: { children: ReactNode }) => children }));
vi.mock("@/components/enterprise/table-skeleton", () => ({ TableSkeleton: () => null }));
vi.mock("@/components/enterprise/empty-state", () => ({ EmptyState: () => null }));
vi.mock("@/components/enterprise/error-state", () => ({ ErrorState: () => null }));
vi.mock("@/components/users/protocol-badge", () => ({ ProtocolBadge: ({ protocol }: { protocol: string }) => createElement("span", null, protocol) }));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/card", () => ({ Card: "section", CardContent: "div" }));
vi.mock("@/components/ui/input", () => ({ Input: "input" }));
vi.mock("@/components/ui/list-filters-menu", () => ({
  ListFiltersMenu: ({ children }: { children: ReactNode }) => children,
  keepFiltersMenuOpen: vi.fn(),
}));
vi.mock("@/components/ui/dropdown-menu", () => ({
  DropdownMenuItem: "menu-item", DropdownMenuLabel: "label", DropdownMenuRadioGroup: "radio-group",
  DropdownMenuRadioItem: "radio-item", DropdownMenuSeparator: "hr", DropdownMenuCheckboxItem: "checkbox-item",
}));
import SessionsPageContent from "@/app/sessions/sessions-page-content";
import { t } from "@/lib/i18n";

const live: AdminSession = {
  session_id: "fixture-active", username: "fixture-active-user", user_id: 11,
  protocol: "openvpn", node_id: 2, node_name: "fixture-node", connected_at: "2030-01-01T01:00:00Z",
  last_seen: "2030-01-01T01:10:00Z", bytes_up: 10, bytes_down: 20, active: true, client_ip: "192.0.2.10",
};
const stored = new Map<string, string>();
let client: QueryClient;
let view: ReactTestRenderer | undefined;
async function settle() { for (let step = 0; step < 3; step++) await act(async () => { await new Promise(resolve => setTimeout(resolve, 0)); }); }
async function mount() {
  await act(async () => { view = create(createElement(QueryClientProvider, { client }, createElement(SessionsPageContent))); });
  await settle();
}
function region() {
  const found = view!.root.findAll(node => node.type === "div" && node.props["data-view"] !== undefined);
  expect(found).toHaveLength(1); return found[0];
}
function toggle(key: string) {
  const found = view!.root.findAll(node => node.type === "button" && node.props["aria-label"] === t(actor.locale, key));
  expect(found).toHaveLength(1); return found[0];
}
beforeEach(() => {
  vi.resetAllMocks(); actor.permissions = ["users.write"]; actor.locale = "en"; stored.clear();
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const location = { origin: "https://panel.invalid", search: "", pathname: "/sessions" };
  io.history.mockImplementation((_state: unknown, _title: string, href: string) => {
    const next = new URL(href, location.origin); location.search = next.search; location.pathname = next.pathname;
  });
  const storage = { getItem: (key: string) => stored.get(key) ?? null, setItem: (key: string, value: string) => { stored.set(key, value); }, removeItem: (key: string) => { stored.delete(key); } };
  vi.stubGlobal("localStorage", storage);
  const events = new EventTarget();
  vi.stubGlobal("window", { location, history: { state: {}, replaceState: io.history }, localStorage: storage,
    addEventListener: events.addEventListener.bind(events), removeEventListener: events.removeEventListener.bind(events),
    dispatchEvent: events.dispatchEvent.bind(events) });
  client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity }, mutations: { retry: false } } });
  io.nodes.mockResolvedValue([]);
  io.list.mockResolvedValue({ items: [live], total: 1 });
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); }); view = undefined;
  await client.cancelQueries(); client.clear(); vi.unstubAllGlobals();
});

describe("sessions view toggle", () => {
  it("restores page, username and protocol from browser Back and from a reload", async () => {
    await mount();
    await act(async () => {
      window.location.search = "?username=alice&protocol=wireguard&active=all";
      window.dispatchEvent(new Event("popstate"));
    });
    await settle();
    expect(io.list.mock.calls.at(-1)?.[0]).toMatchObject({ username: "alice", protocol: "wireguard", active_only: false, offset: 0 });
    await act(async () => { view!.unmount(); });
    await mount();
    expect(io.list.mock.calls.at(-1)?.[0]).toMatchObject({ username: "alice", protocol: "wireguard", active_only: false, offset: 0 });
  });

  it.each(["en", "fa"] as const)("switches between the table and card views and remembers the choice in %s", async locale => {
    actor.locale = locale; await mount();
    expect(region().props["data-view"]).toBe("table");
    expect(toggle("common.tableView").props["aria-pressed"]).toBe(true);
    await act(async () => { toggle("common.gridView").props.onClick(); }); await settle();
    expect(region().props["data-view"]).toBe("grid");
    expect(toggle("common.gridView").props["aria-pressed"]).toBe(true);
    expect(stored.get("apadana:sessions-view")).toBe("grid");
    await act(async () => { toggle("common.tableView").props.onClick(); }); await settle();
    expect(region().props["data-view"]).toBe("table");
    expect(stored.get("apadana:sessions-view")).toBe("table");
  });
  it("opens in the view chosen last time", async () => {
    stored.set("apadana:sessions-view", "grid"); await mount();
    expect(region().props["data-view"]).toBe("grid");
    expect(view!.root.findAll(node => node.type === "tr" && String(node.props.className).includes("data-row"))).toHaveLength(1);
  });
  it("lays the card view out as a grid of cards at every width", () => {
    const css = readFileSync(new URL("./sessions.module.css", import.meta.url), "utf8");
    expect(css).toMatch(/\.tableRegion\[data-view="grid"\] \.table tbody \{[^}]*display: grid;[^}]*grid-template-columns: repeat\(auto-fill/);
    expect(css).toMatch(/\.tableRegion\[data-view="grid"\] \.table thead \{[^}]*clip-path: inset\(50%\)/);
    expect(css).toMatch(/\.tableRegion\[data-view="grid"\] \.mobileLabel \{[^}]*display: block/);
  });
});

describe("sessions one-line rows", () => {
  const headings = () => view!.root.findAll(node => node.type === "th");
  const label = (node: { children: unknown[] }): string => node.children.map(c => typeof c === "string" ? c : label(c as { children: unknown[] })).join("");
  it.each(["en", "fa"] as const)("puts the user first and the connection time last in %s", async locale => {
    actor.locale = locale; await mount();
    const keys = ["sessions.user", "sessions.protocol", "sessions.node", "sessions.columns.down", "sessions.columns.up", "sessions.columns.clientIp", "sessions.connected", "common.actions"];
    expect(headings().map(label)).toEqual(keys.map(key => t(locale, key)));
    const row = view!.root.findAll(node => node.type === "tr" && String(node.props.className).includes("data-row"))[0];
    const cells = row.findAllByType("td");
    expect(cells).toHaveLength(keys.length);
    expect(String(cells[0].props.className)).toContain("user");
    expect(String(cells[cells.length - 2].props.className)).toContain("connected");
    expect(String(cells[cells.length - 1].props.className)).toContain("actions");
  });
  it("drops the actions column for a viewer without disconnect rights", async () => {
    actor.permissions = []; await mount();
    expect(headings()).toHaveLength(7);
    expect(label(headings()[6])).toBe(t("en", "sessions.connected"));
  });
  it("keeps the table view on one line and only stacks the card view", () => {
    const css = readFileSync(new URL("./sessions.module.css", import.meta.url), "utf8");
    expect(css).toMatch(/\.tableRegion\[data-view="table"\] \{ overflow-x: auto; \}/);
    expect(css).toMatch(/\.tableRegion\[data-view="table"\] \.table \{[^}]*min-inline-size: max-content;[^}]*table-layout: auto/);
    expect(css).toMatch(/\.tableRegion\[data-view="table"\] \.row > td, \.tableRegion\[data-view="table"\] \.row > td \* \{[^}]*white-space: nowrap/);
    const stacked = css.slice(css.indexOf("@container sessions (max-width: 1000px)"), css.indexOf("@container sessions (max-width: 540px)"));
    const selectors = stacked.split("\n").filter(line => /^\s+[.:]/.test(line) && !/^\s+\.(content|toolbar|search|pageActions)\b/.test(line));
    expect(selectors.length).toBeGreaterThan(10);
    for (const line of selectors) expect(line.trim().startsWith(':where(.tableRegion[data-view="grid"])')).toBe(true);
  });
});
