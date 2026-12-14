
import { createElement, type ReactNode } from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const io = vi.hoisted(() => ({ list: vi.fn(), push: vi.fn(), replace: vi.fn() }));
const navigation = vi.hoisted(() => ({
  search: "", pathname: "/private/logs", prefix: "private",
  listeners: new Set<() => void>(),
}));
vi.mock("next/navigation", async () => {
  const React = await import("react");
  return {
    usePathname: () => navigation.pathname,
    useSearchParams: () => {
      const search = React.useSyncExternalStore(
        (notify) => { navigation.listeners.add(notify); return () => { navigation.listeners.delete(notify); }; },
        () => navigation.search,
      );
      return React.useMemo(() => new URLSearchParams(search), [search]);
    },
  };
});
vi.mock("@/components/providers/panel-prefix-provider", () => {
  const router = { push: io.push, replace: io.replace };
  return { usePanelPrefix: () => ({ prefix: navigation.prefix }), usePanelRouter: () => router };
});
vi.mock("@/lib/api/endpoints", () => ({ auditApi: { list: io.list } }));
vi.mock("@/components/providers/admin-session-provider", () => ({ useAdminSession: () => ({ permissions: ["logs.read"] }) }));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({ t: (key: string) => key }) }));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock("@/components/logs/clear-logs-dialog", () => ({ ClearLogsButton: () => null }));
vi.mock("@/components/enterprise/empty-state", () => ({ EmptyState: () => null }));
vi.mock("@/components/enterprise/error-state", () => ({ ErrorState: () => null }));
vi.mock("@/components/enterprise/table-skeleton", () => ({ TableSkeleton: () => null }));
vi.mock("@/components/ui/badge", () => ({ Badge: "span" }));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/card", () => ({ Card: "section", CardContent: "div" }));
vi.mock("@/components/ui/input", () => ({ Input: "input" }));
vi.mock("@/components/ui/label", () => ({ Label: "label" }));
vi.mock("@/components/ui/list-filters-menu", () => ({
  ListFiltersMenu: ({ children }: { children: ReactNode }) => children,
  keepFiltersMenuOpen: vi.fn(),
}));
vi.mock("@/components/ui/dropdown-menu", () => ({
  DropdownMenuItem: "div", DropdownMenuLabel: "div", DropdownMenuRadioGroup: "div",
  DropdownMenuRadioItem: "div", DropdownMenuSeparator: "hr",
}));
import { AuditFeedPanel } from "@/components/logs/audit-feed";
import { useUrlFilters } from "@/hooks/use-url-filters";

let client: QueryClient;
let view: ReactTestRenderer | undefined;
const PROBE_DEFAULTS = { action: "all", page: "1", drop: "" };
type Patch = Partial<typeof PROBE_DEFAULTS>;
type Options = { resetKeys?: string[]; replace?: boolean };
let updateHook: ((patch: Patch, options?: Options) => void) | undefined;
function HookProbe() {
  const hook = useUrlFilters(PROBE_DEFAULTS);
  updateHook = hook.setFilters as (patch: Patch, options?: Options) => void;
  return createElement("output", null, JSON.stringify(hook.filters));
}
function publishSearch(search: string) {
  navigation.search = search;
  for (const notify of [...navigation.listeners]) notify();
}
function routeAtBoundary(route: string) {
  const parsed = new URL(route, "https://panel.invalid");
  navigation.pathname = navigation.prefix ? `/${navigation.prefix}${parsed.pathname}` : parsed.pathname;
  publishSearch(parsed.search.slice(1));
}
function text(node: ReactTestInstance | string): string {
  return typeof node === "string" ? node : node.children.map(text).join("");
}
function button(label: string) {
  const found = view!.root.findAllByType("button").filter(node => text(node) === label);
  expect(found).toHaveLength(1);
  return found[0];
}
async function settle() {
  for (let step = 0; step < 3; step++) {
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 0)); });
  }
}
async function mount(probe = false) {
  await act(async () => {
    view = create(createElement(QueryClientProvider, { client },
      probe ? createElement(HookProbe) : createElement(AuditFeedPanel)));
  });
  await settle();
}
async function click(label: string) {
  await act(async () => { button(label).props.onClick(); });
  await settle();
}
function params() { return new URLSearchParams(navigation.search); }
function latestRequest() { return io.list.mock.calls.at(-1)![0]; }
function assertFirstPage() {
  expect(latestRequest().cursor).toBeUndefined();
  expect(button("common.previous").props.disabled).toBe(true);
  expect(params().get("page")).toBeNull();
}

beforeEach(() => {
  vi.resetAllMocks(); updateHook = undefined;
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  navigation.prefix = "private"; navigation.pathname = "/private/logs"; navigation.search = "";
  io.push.mockImplementation(routeAtBoundary);
  io.replace.mockImplementation(routeAtBoundary);
  client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
  io.list.mockImplementation(async (request: { cursor?: number }) => {
    const id = request.cursor === 200 ? 200 : request.cursor === 100 ? 100 : 300;
    return {
      items: [{ id, action: "auth.login", target_type: "user", target_id: String(id),
        actor_user_id: 7, actor_username: "fixture-actor", metadata: {},
        created_at: "2030-01-02T03:04:05Z", ip_address: null }],
      next_cursor: id === 300 ? 200 : id === 200 ? 100 : null,
    };
  });
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); });
  view = undefined; updateHook = undefined;
  await client.cancelQueries(); client.clear();
});

describe("PLAN_P4_H12_regression mounted URL/cursor consistency", () => {
  it.each(["", "private"])("normalizes an unknown deep page with preserved filters, prefix=%s", async prefix => {
    navigation.prefix = prefix; navigation.pathname = prefix ? `/${prefix}/logs` : "/logs";
    navigation.search = "page=3&action=auth.login&actor=7&target=fixture-9&from=2030-01-01&to=2030-01-02&unrelated=keep";
    await mount();
    assertFirstPage();
    expect(io.replace).toHaveBeenCalledTimes(1);
    expect(io.push).not.toHaveBeenCalled();
    const destination = new URL(io.replace.mock.calls[0][0], "https://panel.invalid");
    expect(destination.pathname).toBe("/logs");
    expect(navigation.pathname).toBe(prefix ? `/${prefix}/logs` : "/logs");
    for (const [key, value] of Object.entries({ action: "auth.login", actor: "7", target: "fixture-9", from: "2030-01-01", to: "2030-01-02", unrelated: "keep" })) {
      expect(destination.searchParams.get(key)).toBe(value);
      expect(params().get(key)).toBe(value);
    }
    expect(latestRequest()).toMatchObject({ limit: 50, action: "auth.login", actor: 7, target_id: "fixture-9", from: expect.any(String), to: expect.any(String) });
  });
  it("keeps the ordinary first page and real next/previous cursor chain", async () => {
    await mount(); assertFirstPage();
    expect(io.replace).not.toHaveBeenCalled(); expect(io.push).not.toHaveBeenCalled();
    await click("common.next");
    expect(latestRequest().cursor).toBe(200); expect(params().get("page")).toBe("2");
    expect(button("common.previous").props.disabled).toBe(false);
    await click("common.next");
    expect(latestRequest().cursor).toBe(100); expect(params().get("page")).toBe("3");
    expect(button("common.next").props.disabled).toBe(true);
    await click("common.previous");
    expect(latestRequest().cursor).toBe(200); expect(params().get("page")).toBe("2");
    await click("common.previous"); assertFirstPage();
    expect(io.push).toHaveBeenCalledTimes(4); expect(io.replace).not.toHaveBeenCalled();
  });
  it("normalizes the same later-page URL after remount rather than inventing its cursor", async () => {
    await mount(); await click("common.next");
    expect(params().get("page")).toBe("2");
    await act(async () => { view!.unmount(); }); view = undefined; client.clear();
    io.list.mockClear(); io.push.mockClear(); io.replace.mockClear();
    await mount(); assertFirstPage();
    expect(io.replace).toHaveBeenCalledTimes(1); expect(io.push).not.toHaveBeenCalled();
    expect(io.list.mock.calls.every(([request]) => request.cursor === undefined)).toBe(true);
  });
  it("resets the cursor chain when actual filter input changes", async () => {
    await mount(); await click("common.next"); await click("common.next");
    expect(params().get("page")).toBe("3");
    await act(async () => {
      view!.root.findByProps({ placeholder: "logs.filters.targetIdPlaceholder" }).props.onChange({ target: { value: "changed-target" } });
    });
    await settle(); assertFirstPage();
    expect(params().get("target")).toBe("changed-target");
    expect(latestRequest().target_id).toBe("changed-target");
    io.replace.mockClear();
    await act(async () => { const query = params(); query.set("page", "3"); publishSearch(query.toString()); });
    await settle(); assertFirstPage();
    expect(io.replace).toHaveBeenCalledTimes(1);
    expect(params().get("target")).toBe("changed-target");
  });
  it("preserves hook default push, explicit replace, resetKeys and unrelated query values", async () => {
    navigation.search = "unrelated=keep&drop=remove";
    await mount(true);
    await act(async () => { updateHook!({ action: "login", page: "2" }); });
    await settle();
    expect(io.push).toHaveBeenCalledTimes(1); expect(io.replace).not.toHaveBeenCalled();
    expect(params().get("action")).toBe("login"); expect(params().get("page")).toBe("2");
    expect(params().get("drop")).toBe("remove");
    await act(async () => { updateHook!({ action: "all", page: "1" }, { replace: true, resetKeys: ["drop"] }); });
    await settle();
    expect(io.push).toHaveBeenCalledTimes(1); expect(io.replace).toHaveBeenCalledTimes(1);
    expect(params().toString()).toBe("unrelated=keep");
    expect(io.replace).toHaveBeenLastCalledWith("/logs?unrelated=keep");
    expect(navigation.pathname).toBe("/private/logs");
  });
});
