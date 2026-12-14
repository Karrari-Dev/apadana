
import { ApiError } from "@/lib/api/client";
import { createElement, type ComponentType, type ReactNode } from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Node, User } from "@/types/api";
import { usersListQueryKey, type UsersListQueryParams } from "@/lib/users-list-filters";

const api = vi.hoisted(() => ({
  list: vi.fn(), get: vi.fn(), update: vi.fn(), delete: vi.fn(), reset: vi.fn(),
  nodes: vi.fn(), assigned: vi.fn(), resellers: vi.fn(),
}));
const browser = vi.hoisted(() => ({
  search: "", listeners: new Set<() => void>(), replace: vi.fn(),
  t: (key: string) => key, path: (path: string) => path,
  session: { id: 1, role: "admin", permissions: ["users.read", "users.write"] },
}));
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn(), warning: vi.fn() }));
vi.mock("next/link", () => ({ default: "a" }));
vi.mock("next/navigation", async () => {
  const react = await import("react");
  return { useSearchParams: () => {
    const value = react.useSyncExternalStore(
      (notify) => { browser.listeners.add(notify); return () => { browser.listeners.delete(notify); }; },
      () => browser.search,
    );
    return react.useMemo(() => new URLSearchParams(value), [value]);
  } };
});
vi.mock("next/dynamic", async () => {
  const react = await import("react");
  return { default: (load: () => Promise<ComponentType<Record<string, unknown>>>) => {
    function DeferredDialog(props: Record<string, unknown>) {
      const [Component, setComponent] = react.useState<ComponentType<Record<string, unknown>> | null>(null);
      react.useEffect(() => {
        if (!props.open) return;
        let mounted = true;
        void load().then((component) => { if (mounted) setComponent(() => component); });
        return () => { mounted = false; };
      }, [props.open]);
      return Component && props.open ? react.createElement(Component, props) : null;
    }
    return DeferredDialog;
  } };
});
vi.mock("@/components/providers/panel-prefix-provider", () => ({
  usePanelPath: () => browser.path, usePanelRouter: () => ({ replace: browser.replace }),
}));
vi.mock("@/components/providers/admin-session-provider", () => ({ useAdminSession: () => browser.session }));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({ t: browser.t }) }));
vi.mock("@/hooks/use-reseller-scope", () => ({
  useResellerScope: () => ({ isReseller: false, allowedProtocols: null, scopeReady: true, me: null }),
}));
vi.mock("@/hooks/use-realtime", () => ({ useRealtime: () => ({ status: "connected" }) }));
vi.mock("@/hooks/use-live-sessions", () => ({
  useOnlineSessionCounts: () => ({ data: {}, realtimeStatus: "connected" }),
}));
vi.mock("@/hooks/use-ticking-now", () => ({ useTickingNow: () => Date.parse("2030-01-01T00:00:00Z") }));
vi.mock("@/hooks/use-debounced-url-param", async () => {
  const navigation = await import("next/navigation");
  return { useDebouncedUrlParam: (key: string) => {
    const value = navigation.useSearchParams().get(key) ?? "";
    return { value, debouncedValue: value, setValue: vi.fn(), flush: vi.fn() };
  } };
});
vi.mock("@/lib/api/endpoints", () => ({
  usersApi: { list: api.list, get: api.get, update: api.update, delete: api.delete, listNodes: api.assigned },
  nodesApi: { list: api.nodes }, resellersApi: { list: api.resellers }, trafficApi: { resetUser: api.reset },
}));
vi.mock("sonner", () => ({ toast }));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/card", () => ({ Card: "section", CardContent: "div" }));
vi.mock("@/components/ui/badge", () => ({ Badge: "span" }));
vi.mock("@/components/ui/checkbox", () => ({ Checkbox: "checkbox" }));
vi.mock("@/components/ui/label", () => ({ Label: "label" }));
vi.mock("@/components/ui/dropdown-select", () => ({ DialogSelect: "select", DialogSelectGroup: "div" }));
vi.mock("@/components/ui/unit-segment", () => ({ QuantityWithUnit: "div", UnitSegment: "select" }));
vi.mock("@/components/ui/display-time-preview", () => ({ DisplayTimePreview: "span" }));
vi.mock("@/components/ui/dialog", () => ({
  Dialog: ({ open, children }: { open: boolean; children: ReactNode }) => open ? children : null,
  DialogContent: "dialog", DialogHeader: "header", DialogTitle: "h2", DialogDescription: "p",
}));
vi.mock("@/components/ui/alert-dialog", () => ({
  AlertDialog: ({ open, children }: { open: boolean; children: ReactNode }) => open ? children : null,
  AlertDialogAction: (props: Record<string, unknown>) => createElement("button", { ...props, "data-confirm": true }),
  AlertDialogCancel: "button", AlertDialogContent: "section", AlertDialogDescription: "p",
  AlertDialogFooter: "footer", AlertDialogHeader: "header", AlertDialogTitle: "h2",
}));
vi.mock("@/components/users/user-row-actions", () => ({
  UserRowActions: (props: Record<string, unknown>) => createElement("div", null,
    ...["Edit", "ResetTraffic", "Delete"].map((action) => createElement("button", {
      key: action, "data-action": action, disabled: props.readOnly,
      onClick: props["on" + action],
    }, action))),
}));
vi.mock("@/components/users/user-active-toggle", () => ({
  UserActiveToggle: ({ active, disabled, onToggle }: { active: boolean; disabled: boolean; onToggle: (next: boolean) => void }) =>
    createElement("button", { "data-toggle": true, "data-active": active, disabled, onClick: () => onToggle(!active) }),
}));
vi.mock("@/components/users/users-list-filters", () => ({ UsersListFilters: () => null }));
vi.mock("@/components/users/online-status", () => ({ OnlineStatus: () => null }));
vi.mock("@/components/users/user-expiry-cell", () => ({ UserExpiryCell: () => null }));
vi.mock("@/components/users/user-connections-cell", () => ({ UserConnectionsCell: () => null }));
vi.mock("@/components/users/protocol-badge", () => ({ UserProtocolBadges: () => null }));
vi.mock("@/components/users/shop-catalog-status", () => ({ ShopCatalogStatus: () => null }));
vi.mock("@/components/users/bulk-progress-banner", () => ({ BulkProgressBanner: () => null }));
vi.mock("@/components/users/bulk-operations-dialog", () => ({ BulkOperationsDialog: () => null }));
vi.mock("@/components/users/user-subscription-dialog", () => ({ UserSubscriptionDialog: () => null }));
vi.mock("@/components/users/unified-export-modal", () => ({ UnifiedExportModal: () => null }));
vi.mock("@/components/resellers/reseller-quota-banner", () => ({ ResellerQuotaBanner: () => null }));
vi.mock("@/components/enterprise/page-header", () => ({ PageHeader: ({ actions }: { actions: ReactNode }) => createElement("header", null, actions) }));
vi.mock("@/components/layout/shell-heading", () => ({ ShellHeading: ({ children }: { children: ReactNode }) => children }));
vi.mock("@/components/enterprise/empty-state", () => ({ EmptyState: (props: { title: string }) => createElement("section", { "data-empty": props.title }) }));
vi.mock("@/components/enterprise/error-state", () => ({ ErrorState: () => createElement("section", { "data-error": true }) }));
vi.mock("@/components/enterprise/table-skeleton", () => ({ TableSkeleton: () => createElement("section", { "data-loading": true }) }));
vi.mock("@/components/enterprise/bulk-actions-bar", () => ({ BulkActionsBar: () => null }));
vi.mock("@/components/enterprise/realtime-indicator", () => ({ RealtimeIndicator: () => null }));
vi.mock("@/components/enterprise/status-dot", () => ({ StatusDot: () => null }));
vi.mock("@/components/enterprise/usage-bar", () => ({ UsageBar: () => null }));
import UsersPageContent from "./users-page-content";
import { UserFormDialog } from "@/components/users/user-form-dialog";

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}
const fixtureUser = (id: number): User => ({
  id, username: `fixture-user-${id}`, note: `original-${id}`, tags: [],
  openvpn_enabled: true, wireguard_enabled: false, anyconnect_enabled: false, l2tp_ipsec_enabled: false,
  data_limit_bytes: null, data_limit_mb: null, speed_limit_kbps: 1000, max_connections: 1,
  connection_limit_mode: "strict", start_date: null, expiry_date: null, disabled_until: null,
  grace_until: null, is_active: false, created_at: "2025-01-01T00:00:00Z", updated_at: "2025-01-01T00:00:00Z",
  usage_rx_bytes: 0, usage_tx_bytes: 0, usage_bytes: 0, expiry_on_first_connect: false, expiry_duration_days: null,
});
const node: Node = {
  id: 1, name: "private-node", region: "fixture", public_endpoint: "192.0.2.1",
  agent_endpoint: "http://192.0.2.1:8090", status: "online", hmac_key_id: "fixture", last_heartbeat_at: null,
  created_at: "2025-01-01T00:00:00Z", updated_at: "2025-01-01T00:00:00Z",
};
type Page = { items: User[]; total_count: number; offset: number; next_cursor: null; has_more: boolean };
let store: User[];
let client: QueryClient;
let view: ReactTestRenderer | undefined;
function response(params: UsersListQueryParams): Page {
  const offset = params.offset ?? 0;
  return { items: store.slice(offset, offset + params.limit).map((user) => ({ ...user })),
    total_count: store.length, offset, next_cursor: null, has_more: offset + params.limit < store.length };
}
function key(offset = 0) {
  const params = new URLSearchParams(browser.search);
  return usersListQueryKey({ limit: 50, offset, username: params.get("username") || undefined,
    status: params.get("status") || undefined }, "admin:1");
}
async function flush() {
  for (let turn = 0; turn < 3; turn++) await act(async () => { await new Promise((resolve) => setTimeout(resolve, 0)); });
}
async function mount(search = "") {
  browser.search = search;
  const activeClient = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  client = activeClient;
  activeClient.setQueryData(["nodes", "assignable"], [node]);
  const offset = (Number(new URLSearchParams(search).get("page") || "1") - 1) * 50;
  activeClient.setQueryData(key(offset), response({ limit: 50, offset }));
  await act(async () => { view = create(createElement(QueryClientProvider, { client: activeClient }, createElement(UsersPageContent))); });
  await flush();
}
function row(id: number) {
  const rows = view!.root.findAll((item) => item.type === "tr" && item.findAll((child) => child.type === "a" && child.props.href === `/users/${id}`).length > 0);
  expect(rows).toHaveLength(1);
  return rows[0];
}
async function click(item: ReactTestInstance) {
  expect(item.props.disabled).not.toBe(true);
  await act(async () => { item.props.onClick({ preventDefault() {} }); });
  await flush();
}
async function action(id: number, action: string) { await click(row(id).findByProps({ "data-action": action })); }
async function toggle(id: number) { await click(row(id).findByProps({ "data-toggle": true })); }
function dialog() { return view!.root.findAllByType(UserFormDialog)[0]; }
async function closeEdit() {
  await act(async () => { dialog().props.onOpenChange(false); });
  await flush();
}
async function confirm(label: string) {
  const controls = view!.root.findAll((item) => item.type === "button" && item.props["data-confirm"] && item.props.children === label);
  expect(controls).toHaveLength(1);
  await click(controls[0]);
}
function cached(id: number) { return client.getQueryData<Page>(key())!.items.find((user) => user.id === id)!; }
async function openEdit(id: number, expectReady = true) {
  await action(id, "Edit");
  expect(dialog()?.props.user.id).toBe(id);
  if (expectReady) expect(dialog()!.findAll((item) => item.type === "button" && item.props.type === "submit")[0].props.disabled).not.toBe(true);
}
beforeEach(() => {
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  vi.resetAllMocks();
  store = [fixtureUser(1), fixtureUser(2)];
  browser.search = "";
  browser.replace.mockImplementation((path: string) => {
    browser.search = new URL(path, "https://fixture.invalid").search.slice(1);
    for (const notify of browser.listeners) notify();
  });
  api.list.mockImplementation(async (params: UsersListQueryParams) => response(params));
  api.get.mockImplementation(async (id: number) => ({ ...store.find((user) => user.id === id)! }));
  api.update.mockImplementation(async (id: number, patch: Partial<User>) => {
    store = store.map((user) => user.id === id ? { ...user, ...patch } : user);
    return { ...store.find((user) => user.id === id)! };
  });
  api.delete.mockImplementation(async (id: number) => {
    const deleted = store.find((user) => user.id === id)!;
    store = store.filter((user) => user.id !== id);
    return deleted;
  });
  api.reset.mockResolvedValue({});
  api.nodes.mockResolvedValue([node]); api.assigned.mockResolvedValue([node]); api.resellers.mockResolvedValue([]);
});
afterEach(async () => {
  if (view) await act(async () => view!.unmount());
  view = undefined;
  client?.clear();
});

describe("C07-F01 entity-owned optimistic rollback", () => {
  it("keeps B's successful row when A's earlier optimistic update fails", async () => {
    const a = deferred<User>(), b = deferred<User>();
    api.update.mockImplementation((id: number) => id === 1 ? a.promise : b.promise);
    await mount();
    await toggle(1); await toggle(2);
    const successfulB = { ...store[1], is_active: true, note: "server-success-B" };
    store[1] = successfulB;
    await act(async () => { b.resolve(successfulB); }); await flush();
    expect(cached(2)).toMatchObject(successfulB);
    const reconcile = deferred<Page>(); api.list.mockImplementation(() => reconcile.promise);
    await act(async () => { a.reject(new Error("private A failure")); }); await flush();
    expect(store[1].is_active).toBe(true);
    expect(cached(2)).toMatchObject(successfulB);
    expect(row(2).findByProps({ "data-toggle": true }).props["data-active"]).toBe(true);
    expect(cached(1).is_active).toBe(false);
    await act(async () => { reconcile.resolve(response({ limit: 50, offset: 0 })); }); await flush();
  });
  it("keeps a newer independent cache publication when another row rolls back", async () => {
    const a = deferred<User>(); api.update.mockImplementation(() => a.promise);
    await mount(); await toggle(1);
    store[1] = { ...store[1], is_active: true, note: "newer event B" };
    await act(async () => { client.setQueryData<Page>(key(), (page) => page && ({ ...page, items: page.items.map((user) => user.id === 2 ? { ...store[1] } : user) })); });
    const reconcile = deferred<Page>(); api.list.mockImplementation(() => reconcile.promise);
    await act(async () => { a.reject(new Error("private A failure")); }); await flush();
    expect(cached(2)).toMatchObject({ is_active: true, note: "newer event B" });
    await act(async () => { reconcile.resolve(response({ limit: 50, offset: 0 })); }); await flush();
  });
  it("still restores its own row on a single mutation failure", async () => {
    const pending = deferred<User>(); api.update.mockImplementation(() => pending.promise);
    await mount(); await toggle(1);
    expect(cached(1).is_active).toBe(true);
    await act(async () => { pending.reject(new ApiError("private failure", 500)); }); await flush();
    expect(cached(1)).toMatchObject({ id: 1, is_active: false, note: "original-1" });
    expect(toast.error).toHaveBeenCalledWith("private failure");
  });
  it("keeps ordinary successful optimistic activation", async () => {
    await mount(); await toggle(1);
    expect(store[0].is_active).toBe(true); expect(cached(1).is_active).toBe(true);
  });
});

describe("C07-F02 awaited edit-context ownership", () => {
  for (const target of [null, 2, 1]) {
    it(`late reset GET cannot replace the ${target === null ? "closed" : `new ${target}`} context`, async () => {
      await mount(); await openEdit(1);
      const pending = deferred<User>(); api.get.mockImplementationOnce(() => pending.promise);
      await act(async () => { dialog().props.onResetTraffic(); }); await flush();
      await confirm("users.resetTraffic");
      expect(api.get).toHaveBeenLastCalledWith(1);
      await closeEdit();
      if (target != null) { store[target - 1].note = "current reopened context"; await openEdit(target); }
      await act(async () => { pending.resolve({ ...fixtureUser(1), note: "late reset A" }); }); await flush();
      expect(dialog()?.props.user.id ?? null).toBe(target);
      if (target != null) expect(dialog()!.props.user.note).toBe("current reopened context");
    });
  }
  it("late save A and its old child's unconditional close cannot close B", async () => {
    await mount(); await openEdit(1);
    const pending = deferred<User>(); api.update.mockImplementationOnce(() => pending.promise);
    let save!: Promise<void>;
    await act(async () => { save = view!.root.findByType("form").props.onSubmit({ preventDefault() {}, persist() {} }); });
    await flush(); expect(api.update.mock.calls[0][0]).toBe(1);
    await closeEdit(); await openEdit(2, false);
    expect(dialog()!.props.loading).toBe(true);
    await act(async () => { pending.resolve({ ...fixtureUser(1), note: "saved A" }); await save; }); await flush();
    expect(dialog()?.props.user.id).toBe(2);
    expect(api.update.mock.calls[0][0]).toBe(1);
  });
  it("a current reset GET still refreshes the same open edit snapshot", async () => {
    await mount(); await openEdit(1);
    api.get.mockResolvedValueOnce({ ...store[0], note: "current reset result" });
    await act(async () => { dialog().props.onResetTraffic(); }); await flush();
    await confirm("users.resetTraffic");
    expect(dialog()?.props.user.note).toBe("current reset result");
  });
  it("a current save still closes its own dialog", async () => {
    await mount(); await openEdit(1);
    await act(async () => { await view!.root.findByType("form").props.onSubmit({ preventDefault() {}, persist() {} }); }); await flush();
    expect(api.update).toHaveBeenCalledOnce(); expect(dialog()).toBeUndefined();
  });
  it("the existing handleEdit guard still preserves B after A's initial GET", async () => {
    const pending = deferred<User>(); api.get.mockImplementationOnce(() => pending.promise);
    await mount(); await openEdit(1); await closeEdit(); await openEdit(2);
    await act(async () => { pending.resolve({ ...fixtureUser(1), note: "old initial GET" }); }); await flush();
    expect(dialog()?.props.user.id).toBe(2);
  });
});

describe("C07-F03 final-row deletion offset recovery", () => {
  it("returns from page2 after deleting its only row while preserving filters", async () => {
    store = Array.from({ length: 51 }, (_, index) => fixtureUser(index + 1));
    await mount("page=2&username=fixture&status=disabled");
    await action(51, "Delete"); await confirm("users.dialogs.deleteConfirm"); await flush();
    expect(store).toHaveLength(50);
    expect(new URLSearchParams(browser.search).get("page") || "1").toBe("1");
    expect(new URLSearchParams(browser.search).get("username")).toBe("fixture");
    expect(new URLSearchParams(browser.search).get("status")).toBe("disabled");
    expect(api.list.mock.calls.some(([params]) => params.offset === 0)).toBe(true);
    expect(row(1)).toBeDefined(); expect(row(50)).toBeDefined();
    expect(api.delete).toHaveBeenCalledExactlyOnceWith(51);
  });
  it("keeps ordinary nonempty page2 without forced navigation", async () => {
    store = Array.from({ length: 51 }, (_, index) => fixtureUser(index + 1));
    await mount("page=2");
    expect(row(51)).toBeDefined(); expect(browser.replace).not.toHaveBeenCalled();
  });
  for (const search of ["", "username=no-match"]) {
    it(`keeps genuine first-page empty state for ${search || "unfiltered"}`, async () => {
      store = []; await mount(search);
      expect(view!.root.findAll((item) => item.type === "section" && item.props["data-empty"])).toHaveLength(1);
      expect(browser.replace).not.toHaveBeenCalled();
    });
  }
  it("does not clamp from a pending or failed stale empty response", async () => {
    store = Array.from({ length: 51 }, (_, index) => fixtureUser(index + 1));
    await mount("page=2");
    const pending = deferred<Page>(); api.list.mockImplementation(() => pending.promise);
    await act(async () => {
      client.setQueryData<Page>(key(50), { items: [], total_count: 50, offset: 50, next_cursor: null, has_more: false });
      void client.invalidateQueries({ queryKey: ["users"] });
    }); await flush();
    expect(browser.replace).not.toHaveBeenCalled();
    await act(async () => { pending.reject(new Error("private list failure")); }); await flush();
    expect(browser.replace).not.toHaveBeenCalled();
  });
});
