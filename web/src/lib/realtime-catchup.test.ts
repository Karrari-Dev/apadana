
import { createElement } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useLiveSessions } from "@/hooks/use-live-sessions";
import { REALTIME_POLL_FALLBACK_MS, REALTIME_WS_RECONNECT_BASE_MS } from "./realtime-config";

const api = vi.hoisted(() => ({ sessions: vi.fn() }));
const browser = vi.hoisted(() => ({
  window: Object.assign(new EventTarget(), { location: { protocol: "https:", hostname: "panel.example.com", port: "443" } }),
  document: Object.assign(new EventTarget(), { visibilityState: "visible" }),
  navigator: { onLine: true },
  session: { id: 1, role: "admin" },
}));
vi.mock("@/lib/api/endpoints", () => ({ sessionsApi: { list: api.sessions } }));
vi.mock("@/components/providers/admin-session-provider", () => ({ useAdminSession: () => browser.session }));

class ControlledSocket {
  static OPEN = 1;
  static CONNECTING = 0;
  static CLOSED = 3;
  static instances: ControlledSocket[] = [];
  readyState = ControlledSocket.CONNECTING;
  onopen: (() => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onmessage: ((event: { data: string }) => void) | null = null;
  sent: string[] = [];
  constructor(readonly url: string) { ControlledSocket.instances.push(this); }
  open() { this.readyState = ControlledSocket.OPEN; this.onopen?.(); }
  drop() { this.readyState = ControlledSocket.CLOSED; this.onclose?.(); }
  message(reason: string) { this.onmessage?.({ data: JSON.stringify({ topic: "sessions", payload: { reason } }) }); }
  send(payload: string) { this.sent.push(payload); }
  close() { this.readyState = ControlledSocket.CLOSED; this.onclose?.(); }
}

let client: QueryClient;
let view: ReactTestRenderer | undefined;
let revision: number;
function Probe() {
  const query = useLiveSessions();
  return createElement("output", { "data-status": query.realtimeStatus }, JSON.stringify(query.data));
}
async function flush() { await act(async () => { await vi.advanceTimersByTimeAsync(0); }); }
async function advance(milliseconds: number) {
  await act(async () => { await vi.advanceTimersByTimeAsync(milliseconds); }); await flush();
}
async function mount() {
  const activeClient = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
  client = activeClient;
  await act(async () => { view = create(createElement(QueryClientProvider, { client: activeClient }, createElement(Probe))); });
  await flush();
  expect(api.sessions).toHaveBeenCalledOnce();
  expect(ControlledSocket.instances).toHaveLength(1);
  await act(async () => { ControlledSocket.instances[0].open(); }); await flush();
  return ControlledSocket.instances[0];
}
function current() { return JSON.stringify(client.getQueryData(["sessions", "live", true, 500, "admin:1"])); }
beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true); vi.useFakeTimers(); vi.clearAllMocks();
  vi.stubGlobal("window", browser.window); vi.stubGlobal("document", browser.document);
  vi.stubGlobal("navigator", browser.navigator); vi.stubGlobal("WebSocket", ControlledSocket);
  browser.navigator.onLine = true; browser.document.visibilityState = "visible";
  browser.document.dispatchEvent(new Event("visibilitychange"));
  ControlledSocket.instances = []; revision = 1;
  api.sessions.mockImplementation(async () => [{ username: `revision-${revision}` }]);
});
afterEach(async () => {
  if (view) await act(async () => view!.unmount());
  view = undefined; client?.clear();
  vi.clearAllTimers(); vi.useRealTimers(); vi.unstubAllGlobals();
});

describe("P4-E02 bounded realtime catchup", () => {
  it("refreshes after a transport-only reconnect while the browser stays online", async () => {
    const first = await mount();
    expect(api.sessions).toHaveBeenCalledOnce();
    await act(async () => { first.drop(); });
    revision = 2;
    await advance(REALTIME_WS_RECONNECT_BASE_MS);
    expect(browser.navigator.onLine).toBe(true);
    expect(ControlledSocket.instances).toHaveLength(2);
    const second = ControlledSocket.instances[1];
    await act(async () => { second.open(); second.message("connected"); second.message("tick"); }); await flush();
    expect(view!.root.findByType("output").props["data-status"]).toBe("connected");
    expect(current()).toContain("revision-2");
    expect(api.sessions).toHaveBeenCalledTimes(2);
  });
  it("recovers a lost relay notification within the existing visible/active interval even while WS stays open", async () => {
    const socket = await mount(); revision = 2;
    await act(async () => { socket.message("connected"); socket.message("tick"); }); await flush();
    expect(api.sessions).toHaveBeenCalledOnce();
    await advance(REALTIME_POLL_FALLBACK_MS);
    expect(socket.readyState).toBe(ControlledSocket.OPEN);
    expect(ControlledSocket.instances).toHaveLength(1);
    expect(current()).toContain("revision-2");
    expect(api.sessions).toHaveBeenCalledTimes(2);
    expect(view!.root.findByType("output").props["data-status"]).toBe("connected");
  });
  it("keeps ordinary events effective and connection/tick messages passive", async () => {
    const socket = await mount();
    await act(async () => { socket.message("connected"); socket.message("tick"); }); await flush();
    expect(api.sessions).toHaveBeenCalledOnce();
    revision = 2;
    await act(async () => { socket.message("session_connect"); }); await flush();
    expect(current()).toContain("revision-2"); expect(api.sessions).toHaveBeenCalledTimes(2);
  });
  it("stops freshness/socket work while hidden and after the final unsubscribe", async () => {
    await mount(); revision = 2;
    await act(async () => {
      browser.document.visibilityState = "hidden";
      browser.document.dispatchEvent(new Event("visibilitychange"));
    });
    await advance(2 * REALTIME_POLL_FALLBACK_MS);
    expect(api.sessions).toHaveBeenCalledOnce();
    expect(ControlledSocket.instances.every((socket) => socket.readyState === ControlledSocket.CLOSED)).toBe(true);
    await act(async () => view!.unmount()); view = undefined; client.clear();
    const sockets = ControlledSocket.instances.length;
    await advance(2 * REALTIME_POLL_FALLBACK_MS);
    expect(api.sessions).toHaveBeenCalledOnce(); expect(ControlledSocket.instances).toHaveLength(sockets);
  });
  it("keeps first-mount behavior after a previous channel lifecycle unsubscribed", async () => {
    await mount(); expect(api.sessions).toHaveBeenCalledOnce();
    await act(async () => view!.unmount()); view = undefined; client.clear();
    ControlledSocket.instances = []; api.sessions.mockClear();
    await mount(); expect(api.sessions).toHaveBeenCalledOnce();
  });
});
