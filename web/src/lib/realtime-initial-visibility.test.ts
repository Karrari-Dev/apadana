import { createElement } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useRealtime } from "@/hooks/use-realtime";
import { subscribeRealtime } from "./realtime-manager";
import { REALTIME_POLL_FALLBACK_MS } from "./realtime-config";

const browser = vi.hoisted(() => ({
  window: Object.assign(new EventTarget(), { location: { protocol: "https:", hostname: "panel.example.com", port: "443" } }),
  document: Object.assign(new EventTarget(), { visibilityState: "visible" }),
  navigator: { onLine: true },
}));
class ControlledSocket {
  static CONNECTING = 0;
  static OPEN = 1;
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
  close() { this.readyState = ControlledSocket.CLOSED; this.onclose?.(); }
  send(data: string) { this.sent.push(data); }
}
let view: ReactTestRenderer | undefined;
let sequence = 0;
let interval: number;
let disposers: Array<() => void>;
function watch(topic: string, tick = vi.fn(), pollMs = interval) {
  const status = vi.fn();
  const unsubscribe = subscribeRealtime(topic, tick, status, pollMs);
  let active = true;
  const stop = () => { if (active) { active = false; unsubscribe(); } };
  disposers.push(stop);
  return { tick, status, stop };
}
function Probe({ tick, pollMs }: { tick: (reason?: string) => void; pollMs: number }) {
  const { status } = useRealtime("sessions", tick, pollMs);
  return createElement("output", { "data-status": status });
}
async function visibility(state: "hidden" | "visible") {
  await act(async () => {
    browser.document.visibilityState = state;
    browser.document.dispatchEvent(new Event("visibilitychange"));
  });
}
async function advance(milliseconds: number) {
  await act(async () => { await vi.advanceTimersByTimeAsync(milliseconds); });
}
beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.useFakeTimers();
  vi.clearAllMocks();
  vi.stubGlobal("window", browser.window);
  vi.stubGlobal("document", browser.document);
  vi.stubGlobal("navigator", browser.navigator);
  vi.stubGlobal("WebSocket", ControlledSocket);
  browser.navigator.onLine = true;
  browser.document.visibilityState = "visible";
  browser.document.dispatchEvent(new Event("visibilitychange"));
  ControlledSocket.instances = [];
  disposers = [];
  interval = REALTIME_POLL_FALLBACK_MS + ++sequence;
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); });
  view = undefined;
  for (const stop of disposers) stop();
  expect(vi.getTimerCount()).toBe(0);
  vi.clearAllTimers(); vi.useRealTimers(); vi.unstubAllGlobals();
});

describe("P4-E12 initial hidden realtime subscriptions", () => {
  it("keeps the actual hook's first hidden subscription idle until visible, then resumes", async () => {
    await visibility("hidden");
    const tick = vi.fn();
    await act(async () => { view = create(createElement(Probe, { tick, pollMs: interval })); });
    expect(ControlledSocket.instances).toHaveLength(0);
    await advance(2 * interval);
    expect(tick).not.toHaveBeenCalled();
    await visibility("visible");
    expect(ControlledSocket.instances).toHaveLength(1);
    expect(tick).toHaveBeenCalledExactlyOnceWith("visibility");
    await act(async () => { ControlledSocket.instances[0].open(); });
    expect(view!.root.findByType("output").props["data-status"]).toBe("connected");
    await advance(interval);
    expect(tick.mock.calls.map(([reason]) => reason)).toEqual(["visibility", "poll"]);
  });
  it("does not open a new hidden topic after lifecycle binding already paused an existing channel", async () => {
    const first = watch("users");
    expect(ControlledSocket.instances).toHaveLength(1);
    ControlledSocket.instances[0].open();
    await visibility("hidden");
    expect(ControlledSocket.instances[0].readyState).toBe(ControlledSocket.CLOSED);
    const next = watch("logs", vi.fn(), interval + 1);
    expect(ControlledSocket.instances).toHaveLength(1);
    await advance(2 * (interval + 1));
    expect(first.tick).not.toHaveBeenCalled();
    expect(next.tick).not.toHaveBeenCalled();
    await visibility("visible");
    expect(next.tick).toHaveBeenCalledExactlyOnceWith("visibility");
    expect(ControlledSocket.instances).toHaveLength(3);
  });
  it("does not start a poll-only topic's first hidden interval", async () => {
    await visibility("hidden");
    const channel = watch(`fixture-poll-only-${sequence}`);
    expect(ControlledSocket.instances).toHaveLength(0);
    await advance(2 * interval);
    expect(channel.tick).not.toHaveBeenCalled();
    await visibility("visible");
    expect(channel.tick).toHaveBeenCalledExactlyOnceWith("visibility");
    await advance(interval);
    expect(channel.tick.mock.calls.map(([reason]) => reason)).toEqual(["visibility", "poll"]);
    expect(ControlledSocket.instances).toHaveLength(0);
  });
  it("preserves ordinary visible first-open freshness and final unsubscribe cleanup", async () => {
    const channel = watch("sessions");
    expect(ControlledSocket.instances).toHaveLength(1);
    expect(channel.tick).not.toHaveBeenCalled();
    const socket = ControlledSocket.instances[0]; socket.open();
    expect(channel.status).toHaveBeenLastCalledWith("connected");
    expect(channel.tick).not.toHaveBeenCalled();
    await advance(interval);
    expect(channel.tick).toHaveBeenCalledExactlyOnceWith("poll");
    channel.stop();
    expect(socket.readyState).toBe(ControlledSocket.CLOSED);
    const ticks = channel.tick.mock.calls.length;
    await advance(2 * interval);
    expect(channel.tick).toHaveBeenCalledTimes(ticks);
    expect(ControlledSocket.instances).toHaveLength(1);
  });
  it("preserves the existing active-channel hide/pause/visible-resume path", async () => {
    const channel = watch("nodes");
    ControlledSocket.instances[0].open();
    await visibility("hidden");
    expect(ControlledSocket.instances[0].readyState).toBe(ControlledSocket.CLOSED);
    await advance(2 * interval);
    expect(channel.tick).not.toHaveBeenCalled();
    await visibility("visible");
    expect(channel.tick).toHaveBeenCalledExactlyOnceWith("visibility");
    expect(ControlledSocket.instances).toHaveLength(2);
  });
  it("does not retain transport work when a hidden first subscription ends before visibility returns", async () => {
    await visibility("hidden");
    const channel = watch("traffic");
    channel.stop();
    await visibility("visible"); await advance(2 * interval);
    expect(ControlledSocket.instances).toHaveLength(0);
    expect(channel.tick).not.toHaveBeenCalled();
  });
});
