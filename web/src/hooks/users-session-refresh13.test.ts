
import { createElement } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

const io = vi.hoisted(() => ({ list: vi.fn(), ids: vi.fn(), counts: vi.fn(), revision: 1 }));
const browser = vi.hoisted(() => ({
  window: Object.assign(new EventTarget(), { location: { protocol: "https:", hostname: "panel.example.com", port: "443" } }),
  document: Object.assign(new EventTarget(), { visibilityState: "visible" }),
  navigator: { onLine: true },
}));
vi.mock("@/lib/api/endpoints", () => ({ usersApi: { list: io.list } }));
vi.mock("@/components/providers/admin-session-provider", () => ({
  useAdminSession: () => ({ id: 1, role: "admin", permissions: ["*"] }),
}));
import { useUsersList } from "./use-users-list";
import { REALTIME_POLL_MS } from "@/lib/realtime-config";

class Socket {
  static CONNECTING = 0; static OPEN = 1; static CLOSED = 3;
  static instances: Socket[] = [];
  readyState = Socket.CONNECTING;
  onopen: (() => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onmessage: ((event: { data: string }) => void) | null = null;
  constructor(readonly url: string) { Socket.instances.push(this); }
  open() { this.readyState = Socket.OPEN; this.onopen?.(); }
  close() { this.readyState = Socket.CLOSED; this.onclose?.(); }
  send() {   }
  frame(payload: Record<string, unknown>) {
    this.onmessage?.({ data: JSON.stringify({ topic: "sessions", payload }) });
  }
}

let client: QueryClient;
let view: ReactTestRenderer | undefined;
function Page({ paused = false }: { paused?: boolean }) {
  useUsersList({ limit: 50, offset: 0 }, { paused });
  useQuery({ queryKey: ["sessions", "online-user-ids", "admin:1"], queryFn: io.ids, staleTime: Infinity });
  useQuery({ queryKey: ["sessions", "online-counts", "admin:1"], queryFn: io.counts, staleTime: Infinity });
  return null;
}
async function flush() {
  for (let turn = 0; turn < 6; turn++) await act(async () => { await vi.advanceTimersByTimeAsync(0); });
}
async function mount(paused = false) {
  client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
  await act(async () => { view = create(createElement(QueryClientProvider, { client }, createElement(Page, { paused }))); });
  await flush();
  for (const socket of Socket.instances) await act(async () => socket.open());
  client.setQueryData(["sessions", "online-user-ids", "reseller:99"], [99]);
  client.setQueryData(["sessions", "online-counts", "reseller:99"], { 99: 7 });
  io.ids.mockClear(); io.counts.mockClear();
}
function sessions() {
  const socket = Socket.instances.find(row => row.url.endsWith("/sessions") && row.readyState === Socket.OPEN);
  expect(socket).toBeDefined();
  return socket!;
}
function current() {
  return [client.getQueryData(["sessions", "online-user-ids", "admin:1"]),
    client.getQueryData(["sessions", "online-counts", "admin:1"])];
}
async function visibility(visible: boolean) {
  await act(async () => {
    browser.document.visibilityState = visible ? "visible" : "hidden";
    browser.document.dispatchEvent(new Event("visibilitychange"));
  });
  await flush();
}
beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true); vi.useFakeTimers(); vi.clearAllMocks();
  vi.stubGlobal("window", browser.window); vi.stubGlobal("document", browser.document);
  vi.stubGlobal("navigator", browser.navigator); vi.stubGlobal("WebSocket", Socket);
  browser.document.visibilityState = "visible"; browser.navigator.onLine = true;
  browser.document.dispatchEvent(new Event("visibilitychange")); Socket.instances = []; io.revision = 1;
  io.list.mockResolvedValue({ items: [{ id: 1, node_sync_state: "synced" }], total_count: 1 });
  io.ids.mockImplementation(async () => [io.revision]);
  io.counts.mockImplementation(async () => ({ [io.revision]: io.revision }));
});
afterEach(async () => {
  if (view) await act(async () => view!.unmount());
  view = undefined; client?.clear();
  try {
    for (let turn = 0; turn < 6; turn++) await act(async () => { await vi.advanceTimersByTimeAsync(1); });
    expect(vi.getTimerCount()).toBe(0);
  } finally {
    vi.clearAllTimers(); vi.useRealTimers(); vi.unstubAllGlobals();
  }
});

it("coalesced session poll/full_refresh updates both online projections once and keeps other actor caches inactive", async () => {
  await mount(); io.revision = 2;
  await act(async () => { for (let index = 0; index < 20; index++) sessions().frame({ reason: "poll", full_refresh: true }); });
  await flush();
  expect(current()).toEqual([[2], { 2: 2 }]);
  expect(io.ids).toHaveBeenCalledOnce(); expect(io.counts).toHaveBeenCalledOnce();
  expect(client.getQueryData(["sessions", "online-user-ids", "reseller:99"])).toEqual([99]);
});
it("visibility catchup refreshes current online projections after hidden frames were ignored", async () => {
  await mount(); const stale = sessions();
  await visibility(false); io.revision = 2;
  await act(async () => stale.frame({ reason: "poll", full_refresh: true })); await flush();
  expect(io.ids).not.toHaveBeenCalled(); expect(io.counts).not.toHaveBeenCalled();
  await visibility(true);
  expect(current()).toEqual([[2], { 2: 2 }]);
  expect(io.ids).toHaveBeenCalledOnce(); expect(io.counts).toHaveBeenCalledOnce();
});
it("HTTP freshness poll refreshes online projections without requiring a named session push", async () => {
  await mount(); io.revision = 2;
  await act(async () => { await vi.advanceTimersByTimeAsync(REALTIME_POLL_MS); }); await flush();
  expect(current()).toEqual([[2], { 2: 2 }]);
  expect(io.ids).toHaveBeenCalledOnce(); expect(io.counts).toHaveBeenCalledOnce();
});
it("explicit full_refresh metadata promotes a passive reason to a safe full refresh", async () => {
  await mount(); io.revision = 2;
  await act(async () => sessions().frame({ reason: "tick", full_refresh: true })); await flush();
  expect(current()).toEqual([[2], { 2: 2 }]);
});
it("ordinary session pushes still refresh while ordinary tick and connected stay passive", async () => {
  await mount(); io.revision = 2;
  await act(async () => { sessions().frame({ reason: "tick" }); sessions().frame({ reason: "connected" }); }); await flush();
  expect(io.ids).not.toHaveBeenCalled(); expect(io.counts).not.toHaveBeenCalled();
  await act(async () => sessions().frame({ reason: "session_connect" })); await flush();
  expect(current()).toEqual([[2], { 2: 2 }]);
});
it("paused consumers do not open a sessions channel or refresh either online projection", async () => {
  await mount(true); io.revision = 2;
  expect(Socket.instances.some(row => row.url.endsWith("/sessions"))).toBe(false);
  await visibility(false); await visibility(true);
  expect(io.ids).not.toHaveBeenCalled(); expect(io.counts).not.toHaveBeenCalled();
});
