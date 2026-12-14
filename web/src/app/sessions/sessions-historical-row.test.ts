
import { createElement, type ElementType, type ReactNode } from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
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
import { formatDatePrecise } from "@/lib/utils";
import { t } from "@/lib/i18n";

const live: AdminSession = {
  session_id: "fixture-active", username: "fixture-active-user", user_id: 11,
  protocol: "openvpn", node_id: 2, node_name: "fixture-node", connected_at: "2030-01-01T01:00:00Z",
  last_seen: "2030-01-01T01:10:00Z", bytes_up: 10, bytes_down: 20, active: true, client_ip: "192.0.2.10",
};
const closed: AdminSession = { ...live, session_id: "fixture-historical", username: "fixture-closed-user", user_id: 12,
  active: false, last_seen: "2030-01-02T02:30:00Z" };
let client: QueryClient;
let view: ReactTestRenderer | undefined;
function text(node: ReactTestInstance | string): string { return typeof node === "string" ? node : node.children.map(text).join(""); }
function row(username: string) {
  const matches = view!.root.findAll(node => node.type === "tr" && node.props.className?.includes("data-row") && text(node).includes(username));
  expect(matches).toHaveLength(1); return matches[0];
}
async function settle() { for (let step = 0; step < 3; step++) await act(async () => { await new Promise(resolve => setTimeout(resolve, 0)); }); }
async function mount() {
  await act(async () => { view = create(createElement(QueryClientProvider, { client }, createElement(SessionsPageContent))); });
  await settle();
}
async function includeClosed() {
  const groups = view!.root.findAllByType("radio-group" as ElementType).filter(group => group.findAllByType("radio-item" as ElementType)
    .some(item => item.props.value === "all" && text(item) === t(actor.locale, "sessions.filters.includeClosed")));
  expect(groups).toHaveLength(1);
  await act(async () => { groups[0].props.onValueChange("all"); }); await settle();
  expect(io.list.mock.calls.at(-1)![0].active_only).toBe(false);
}
beforeEach(() => {
  vi.resetAllMocks(); actor.permissions = ["users.write"]; actor.locale = "en";
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const location = { origin: "https://panel.invalid", search: "", pathname: "/sessions" };
  io.history.mockImplementation((_state: unknown, _title: string, href: string) => {
    const next = new URL(href, location.origin); location.search = next.search; location.pathname = next.pathname;
  });
  vi.stubGlobal("window", { location, addEventListener: vi.fn(), removeEventListener: vi.fn(), history: { state: {}, replaceState: io.history },
    localStorage: { getItem: () => null, setItem: vi.fn(), removeItem: vi.fn() } });
  client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity }, mutations: { retry: false } } });
  io.nodes.mockResolvedValue([]);
  io.list.mockImplementation(async (request: { active_only: boolean }) => ({ items: request.active_only ? [live] : [live, closed], total: request.active_only ? 1 : 2 }));
  io.disconnect.mockResolvedValue({ accepted: true, message: "fixture admission only" });
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); }); view = undefined;
  await client.cancelQueries(); client.clear(); vi.unstubAllGlobals();
});

describe("PLAN_P4_T08_regression actual historical session row", () => {
  it.each(["en", "fa"] as const)("distinguishes active/history and renders server last_seen in %s", async locale => {
    actor.locale = locale; await mount();
    expect(io.list.mock.calls[0][0].active_only).toBe(true);
    await includeClosed();
    expect(text(row(live.username))).toContain(t(locale, "common.active"));
    expect(text(row(closed.username))).toContain(t(locale, "common.inactive"));
    expect(text(row(closed.username))).toContain(t(locale, "sessions.lastSeen"));
    expect(text(row(closed.username))).toContain(formatDatePrecise(closed.last_seen!));
    expect(io.disconnect).not.toHaveBeenCalled();
  });
  it("disables historical disconnect and refuses dispatch through its actual handler", async () => {
    await mount(); await includeClosed();
    const button = row(closed.username).findByType("button");
    expect(button.props.disabled).toBe(true);
    await act(async () => { button.props.onClick(); }); await settle();
    expect(io.disconnect).not.toHaveBeenCalled();
    expect(row(live.username).findByType("button").props.disabled).toBe(false);
  });
  it("preserves authorized active disconnect payload and pending busy state", async () => {
    let resolve!: (value: { accepted: boolean; pending: boolean; session_id: string; message: string }) => void;
    io.disconnect.mockImplementation(() => new Promise(done => { resolve = done; }));
    await mount();
    expect(row(live.username).findByType("button").props.disabled).toBe(false);
    await act(async () => { row(live.username).findByType("button").props.onClick(); }); await settle();
    expect(io.disconnect).toHaveBeenCalledExactlyOnceWith(live.session_id, { user_id: live.user_id, protocol: live.protocol, node_id: live.node_id });
    expect(row(live.username).findByType("button").props.disabled).toBe(true);
    await act(async () => { resolve({ accepted: false, pending: true, session_id: live.session_id, message: "disconnecting" }); }); await settle();
    expect(row(live.username).findByType("button").props.disabled).toBe(false);
  });
  it("preserves read-only permissions for active and historical rows", async () => {
    actor.permissions = ["users.read"]; await mount(); await includeClosed();
    expect(row(live.username).findAllByType("button")).toHaveLength(0);
    expect(row(closed.username).findAllByType("button")).toHaveLength(0);
    expect(io.disconnect).not.toHaveBeenCalled();
  });
});
