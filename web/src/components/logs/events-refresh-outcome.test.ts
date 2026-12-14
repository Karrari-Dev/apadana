import { createElement, type ReactElement, type ReactNode } from "react";
import { act, create, type ReactTestRenderer, type ReactTestInstance } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { t as translate } from "@/lib/i18n";
import type { PanelEventEntry, PanelEventSummary } from "@/types/api";

const api = vi.hoisted(() => ({ list: vi.fn(), summary: vi.fn() }));
const notices = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn(), message: vi.fn(), warning: vi.fn() }));
const admin = vi.hoisted(() => ({ id: 1, username: "fixture", role: "owner", permissions: ["logs.read"] }));
const browser = vi.hoisted(() => ({ search: "", listeners: new Set<() => void>() }));
vi.mock("next/navigation", async () => {
  const { useSyncExternalStore } = await import("react");
  return { useSearchParams: () => new URLSearchParams(useSyncExternalStore(
    (listener) => { browser.listeners.add(listener); return () => { browser.listeners.delete(listener); }; },
    () => browser.search,
  )) };
});
function navigate(search: string) {
  browser.search = search;
  browser.listeners.forEach((listener) => listener());
}
function tr(key: string, vars?: Record<string, string | number>) { return translate("en", key, vars); }
vi.mock("@/lib/api/endpoints", () => ({ eventsApi: api }));
vi.mock("@/components/providers/admin-session-provider", () => ({ useAdminSession: () => admin }));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({ t: tr }) }));
vi.mock("@/components/providers/panel-prefix-provider", () => ({ usePanelPath: () => (path: string) => path }));
vi.mock("@/hooks/use-realtime", () => ({ useRealtime: () => ({ status: "online" }) }));
vi.mock("@/hooks/use-clipboard", () => ({ useClipboard: () => ({ copy: vi.fn() }) }));
vi.mock("@/hooks/use-debounced-value", () => ({ useDebouncedValue: (value: unknown) => value }));
vi.mock("next/link", () => ({ default: "a" }));
vi.mock("sonner", () => ({ toast: notices }));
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
vi.mock("@/components/enterprise/realtime-indicator", () => ({ RealtimeIndicator: () => null }));
vi.mock("@/components/logs/support-report-panel", () => ({ SupportReportPanel: () => null }));
vi.mock("@/components/logs/clear-logs-dialog", () => ({ ClearLogsButton: () => null }));
import { EventsFeedPanel } from "@/components/logs/events-feed";
import { LogSummaryCards } from "@/components/logs/log-summary-cards";

let client: QueryClient;
let view: ReactTestRenderer | undefined;
let cleanupPending: (() => void)[];
const week: PanelEventSummary = { window_hours: 168, error_count: 7, warn_count: 8, info_count: 9 };
const zero: PanelEventSummary = { window_hours: 168, error_count: 0, warn_count: 0, info_count: 0 };
const page = { items: [] as PanelEventEntry[], next_cursor: null, limit: 50 };
const summaryKey = ["panel-events", "summary", 168];
function text(node: ReactTestInstance | string): string {
  return typeof node === "string" ? node : node.children.map(text).join("");
}
function values() {
  return view!.root.findAll(node => node.type === "p" && node.props.className === "stat-value").map(text);
}
function allText() { return text(view!.root); }
async function settle() {
  for (let i = 0; i < 3; i++) await act(async () => { await new Promise(resolve => setTimeout(resolve, 0)); });
}
async function mount(component: ReactElement = createElement(EventsFeedPanel)) {
  await act(async () => {
    view = create(createElement(QueryClientProvider, { client }, component));
  });
  await settle();
}
function deferred<T>(fallback: T) {
  let resolve!: (value: T) => void;
  let reject!: (reason: Error) => void;
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no; });
  cleanupPending.push(() => resolve(fallback));
  return { promise, resolve, reject };
}
function refresh() {
  const controls = view!.root.findAll(node => node.type === "button" && text(node) === tr("common.refresh"));
  expect(controls).toHaveLength(1);
  act(() => { void controls[0].props.onClick(); });
}
beforeEach(() => {
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  vi.resetAllMocks();
  cleanupPending = [];
  navigate("");
  vi.stubGlobal("window", {
    location: { pathname: "/custom/logs/", get search() { return browser.search; }, hash: "" },
    history: { replaceState: (_state: unknown, _title: string, value: string) => {
      navigate(new URL(value, "https://panel.invalid").search);
    } },
  });
  client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
  api.list.mockResolvedValue(page);
  api.summary.mockResolvedValue(week);
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); });
  view = undefined;
  for (const release of cleanupPending) release();
  await client.cancelQueries();
  client.clear();
  vi.unstubAllGlobals();
});

describe("Events route filters", () => {
  it("uses restored filters on load, keeps audit params and restores them again after remount", async () => {
    navigate("?event_source=wireguard&event_q=peer&actor=alice&page=4");
    await mount();
    expect(api.list).toHaveBeenLastCalledWith(expect.objectContaining({ source: "wireguard", q: "peer", cursor: undefined }));
    const filter = view!.root.findAll((node) => typeof node.props.onValueChange === "function")[0];
    await act(async () => filter.props.onValueChange("agent"));
    await act(async () => view!.root.findByType("input").props.onChange({ target: { value: "restart" } }));
    await settle();
    expect(new URLSearchParams(browser.search).get("actor")).toBe("alice");
    expect(new URLSearchParams(browser.search).get("page")).toBe("4");
    expect(api.list).toHaveBeenLastCalledWith(expect.objectContaining({ source: "agent", q: "restart", cursor: undefined }));
    await act(async () => view!.unmount());
    await mount();
    expect(api.list).toHaveBeenLastCalledWith(expect.objectContaining({ source: "agent", q: "restart" }));
    await act(async () => navigate("?event_source=panel&event_q=restore"));
    await settle();
    expect(api.list).toHaveBeenLastCalledWith(expect.objectContaining({ source: "panel", q: "restore", cursor: undefined }));
  });
});

describe("P4-E10 actual refresh outcomes and summary availability", () => {
  it("waits for both real refetch outcomes before success", async () => {
    await mount();
    const list = deferred(page), summary = deferred(week);
    api.list.mockReturnValueOnce(list.promise);
    api.summary.mockReturnValueOnce(summary.promise);
    refresh();
    expect(notices.success).not.toHaveBeenCalled();
    await act(async () => { list.resolve(page); });
    await settle();
    expect(notices.success).not.toHaveBeenCalled();
    await act(async () => { summary.resolve(week); });
    await settle();
    expect(notices.success).toHaveBeenCalledExactlyOnceWith(tr("logs.eventsRefreshed"));
    expect(notices.error).not.toHaveBeenCalled();
  });

  for (const failed of ["list", "summary"] as const) {
    it(`${failed} failure cannot produce a success notification even when its peer succeeds`, async () => {
      await mount();
      const list = deferred(page), summary = deferred(week);
      api.list.mockReturnValueOnce(list.promise);
      api.summary.mockReturnValueOnce(summary.promise);
      refresh();
      await act(async () => {
        if (failed === "list") { list.reject(new Error("synthetic list failure")); summary.resolve(week); }
        else { summary.reject(new Error("synthetic summary failure")); list.resolve(page); }
      });
      await settle();
      expect(client.getQueryState(failed === "summary" ? summaryKey : ["panel-events", 1, undefined, "all", ""])?.status).toBe("error");
      expect(notices.success).not.toHaveBeenCalled();
      expect(notices.error).toHaveBeenCalledTimes(1);
    });
  }

  it("a failed initial summary query does not invent three zero counts", async () => {
    api.summary.mockRejectedValue(new Error("synthetic summary unavailable"));
    await mount();
    expect(client.getQueryState(summaryKey)?.status).toBe("error");
    expect(values()).not.toContain("0");
    expect(allText()).toMatch(/unknown|unavailable|not available|unable|could not|failed|something went wrong|—/i);
  });

  it("absent nonloading summary data stays unavailable, rather than known zero", async () => {
    await mount(createElement(LogSummaryCards, { summary: undefined, loading: false }));
    expect(values()).not.toContain("0");
    expect(allText()).toMatch(/unknown|unavailable|not available|unable|could not|failed|something went wrong|—/i);
  });

  it("retained summary data after a failed refresh is marked stale or unavailable", async () => {
    await mount();
    expect(values()).toEqual(["7"]);
    api.summary.mockRejectedValueOnce(new Error("synthetic summary refresh failure"));
    await act(async () => { await client.refetchQueries({ queryKey: summaryKey, exact: true }); });
    await settle();
    expect(client.getQueryState(summaryKey)?.status).toBe("error");
    expect(values()).not.toContain("0");
    expect(allText()).toMatch(/unknown|unavailable|not available|unable|could not|failed|last known|last successful|stale|outdated|last updated|something went wrong/i);
  });

  it("preserves real successful zero counts", async () => {
    api.summary.mockResolvedValue(zero);
    await mount();
    expect(client.getQueryState(summaryKey)?.status).toBe("success");
    expect(values()).toEqual(["0"]);
  });

  it("preserves the loading presentation without fabricated counts", async () => {
    const pending = deferred(week);
    api.summary.mockReturnValue(pending.promise);
    await mount();
    expect(client.getQueryState(summaryKey)?.status).toBe("pending");
    expect(values()).toEqual([]);
  });

  it("preserves the list's existing error and retry presentation", async () => {
    api.list.mockRejectedValue(new Error("synthetic list unavailable"));
    await mount();
    expect(allText()).toContain(tr("common.somethingWrong"));
    expect(view!.root.findAll(node => node.type === "button" && text(node) === tr("common.retry"))).toHaveLength(1);
    expect(values()).toEqual(["7"]);
  });

  it("preserves C19-F02 seven-day cache identity beside a day summary", async () => {
    const day = { window_hours: 24, error_count: 1, warn_count: 2, info_count: 3 };
    client.setQueryData(["panel-events", "summary", 24], day);
    await mount();
    expect(api.summary).toHaveBeenCalledWith(168);
    expect(client.getQueryData(["panel-events", "summary", 24])).toEqual(day);
    expect(client.getQueryData(summaryKey)).toEqual(week);
    expect(values()).toEqual(["7"]);
  });

  it("preserves projected remote-node attribution in the actual event row", async () => {
    const entry: PanelEventEntry = { id: 42, severity: "error", source: "collector", logger_name: null,
      message: "synthetic collector issue", context: { node_id: 42, node_name: "edge-fixture" },
      created_at: "2030-01-01T00:00:00Z" };
    api.list.mockResolvedValue({ ...page, items: [entry] });
    await mount();
    const links = view!.root.findAll(node => node.type === "a" && node.props.href === "/nodes");
    expect(links).toHaveLength(1);
    expect(text(links[0])).toContain("edge-fixture");
    expect(text(links[0])).toContain("42");
    expect(entry.context).toEqual({ node_id: 42, node_name: "edge-fixture" });
  });
});

it("refreshes only the unfiltered first page of live events", async () => {
  await mount();
  const options = (search: string) => client.getQueryCache().find({
    queryKey: ["panel-events", 1, undefined, "all", search],
  })?.options as { refetchInterval?: number | false; refetchOnMount?: boolean };
  expect(options("")).toMatchObject({ refetchInterval: 15_000, refetchOnMount: true });
  const input = view!.root.findByProps({ "aria-label": tr("logs.filters.searchPlaceholder") });
  await act(async () => { input.props.onChange({ currentTarget: { value: "history" }, target: { value: "history" } }); });
  await settle();
  expect(options("history")).toMatchObject({ refetchInterval: false, refetchOnMount: true });
});
