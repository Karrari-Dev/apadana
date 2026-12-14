import { createElement } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

const io = vi.hoisted(() => ({ list: vi.fn(), callbacks: new Map<string, Set<(reason?: string) => void>>() }));
vi.mock("@/lib/api/endpoints", () => ({ usersApi: { list: io.list } }));
vi.mock("@/components/providers/admin-session-provider", () => ({
  useAdminSession: () => ({ id: 1, role: "admin", permissions: ["*"] }),
}));
vi.mock("./use-realtime", async () => {
  const react = await import("react");
  return { useRealtime: (topic: string, tick: (reason?: string) => void, _interval?: number, enabled = true) => {
    const latest = react.useRef(tick); latest.current = tick;
    react.useEffect(() => {
      if (!enabled) return;
      const callback = (reason?: string) => latest.current(reason);
      const rows = io.callbacks.get(topic) ?? new Set(); io.callbacks.set(topic, rows); rows.add(callback);
      return () => { rows.delete(callback); };
    }, [topic, enabled]);
    return { status: "connected" };
  } };
});
import { useUsersList } from "./use-users-list";
import { usersListQueryKey } from "@/lib/users-list-filters";

let client: QueryClient;
let view: ReactTestRenderer | undefined;
const params = { limit: 50, offset: 0 };
function Page({ paused = false }: { paused?: boolean }) {
  const result = useUsersList(params, { paused });
  return createElement("output", null, JSON.stringify(result.data));
}
async function flush() {
  for (let i = 0; i < 4; i++) await act(async () => { await new Promise((done) => setTimeout(done, 0)); });
}
async function mount(paused = false) {
  client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
  await act(async () => { view = create(createElement(QueryClientProvider, { client }, createElement(Page, { paused }))); });
  await flush();
}
beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true); vi.resetAllMocks(); io.callbacks.clear();
  io.list.mockResolvedValue({ items: [{ id: 1, usage_bytes: 0, node_sync_state: "synced" }], total_count: 1000 });
});
afterEach(async () => { if (view) await act(async () => view!.unmount()); view = undefined; client?.clear(); io.callbacks.clear(); vi.unstubAllGlobals(); });

it("traffic bursts refresh one visible page without loading cached pages or user details", async () => {
  await mount();
  client.setQueryData(usersListQueryKey({ limit: 50, offset: 50 }, "admin:1"), { items: [{ id: 51, usage_bytes: 91 }] });
  client.setQueryData(["users", 999], { id: 999, usage_bytes: 92 });
  io.list.mockClear(); io.list.mockResolvedValue({ items: [{ id: 1, usage_bytes: 200, node_sync_state: "synced" }], total_count: 1000 });
  await act(async () => { for (let i = 0; i < 10; i++) for (const tick of io.callbacks.get("traffic") ?? []) tick("traffic_ingest"); });
  await flush();
  expect(io.list).toHaveBeenCalledExactlyOnceWith(params);
  expect(client.getQueryData<{ items: Array<{ usage_bytes: number }> }>(usersListQueryKey(params, "admin:1"))?.items[0].usage_bytes).toBe(200);
  expect(client.getQueryData(["users", 999])).toEqual({ id: 999, usage_bytes: 92 });
});
it("paused pages and passive traffic ticks do not fetch", async () => {
  await mount(true); io.list.mockClear();
  await act(async () => { for (const tick of io.callbacks.get("traffic") ?? []) tick("traffic_ingest"); });
  await flush(); expect(io.list).not.toHaveBeenCalled();
});
