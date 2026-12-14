import {
  REALTIME_POLL_FALLBACK_MS,
  REALTIME_WS_MAX_FAILURES,
  REALTIME_WS_RECONNECT_BASE_MS,
  REALTIME_WS_RECONNECT_MAX_MS,
  REALTIME_WS_TOPICS,
  REALTIME_WS_UPGRADE_PROBE_MS,
  type RealtimeStatus,
} from "@/lib/realtime-config";
import { resolveWsUrl as resolveWsUrlFromConfig } from "@/lib/resolve-ws-url";

type TickListener = (reason?: string) => void;
type StatusListener = (status: RealtimeStatus) => void;

type WsPayload = {
  topic?: string;
  payload?: { reason?: string; full_refresh?: boolean };
};

function resolveWsUrl(topic: string): string {
  return resolveWsUrlFromConfig(topic);
}

function topicUsesWebSocket(topic: string): boolean {
  return REALTIME_WS_TOPICS.has(topic);
}


class TopicChannel {
  private listeners = new Set<TickListener>();
  private statusListeners = new Set<StatusListener>();
  private status: RealtimeStatus = "disconnected";
  private pollId: ReturnType<typeof setInterval> | null = null;
  private reconnectId: ReturnType<typeof setTimeout> | null = null;
  private upgradeProbeId: ReturnType<typeof setTimeout> | null = null;
  private pingId: ReturnType<typeof setInterval> | null = null;
  private ws: WebSocket | null = null;
  private refCount = 0;
  private closed = false;
  private visible = typeof document === "undefined" || document.visibilityState === "visible";
  private wsFailures = 0;
  private opened = false;
  private pollOnly: boolean;

  constructor(
    private readonly topic: string,
    private readonly pollIntervalMs: number,
  ) {
    this.pollOnly = !topicUsesWebSocket(topic);
  }

  subscribe(onTick: TickListener, onStatus: StatusListener): () => void {
    this.refCount += 1;
    this.listeners.add(onTick);
    this.statusListeners.add(onStatus);
    onStatus(this.status);
    if (this.refCount === 1) this.start();

    return () => {
      this.listeners.delete(onTick);
      this.statusListeners.delete(onStatus);
      this.refCount -= 1;
      if (this.refCount === 0) this.shutdown();
    };
  }

  setPageVisible(visible: boolean) {
    this.visible = visible;
    if (!visible) {
      this.stopPolling();
      this.clearReconnect();
      this.clearUpgradeProbe();
      this.closeWebSocket();
      return;
    }
    if (this.refCount > 0 && !this.closed) {
      this.syncStatus();
      this.tick("visibility");
      this.startTransport();
    }
  }

  onNetworkOnline() {
    if (this.refCount === 0 || this.closed) return;
    this.wsFailures = 0;
    this.clearUpgradeProbe();
    this.syncStatus();
    this.tick();
    this.startTransport();
  }

  onNetworkOffline() {
    this.setStatus("disconnected");
    this.clearReconnect();
    this.clearUpgradeProbe();
    this.closeWebSocket();
    this.stopPolling();
  }

  private syncStatus() {
    if (typeof navigator !== "undefined" && !navigator.onLine) {
      this.setStatus("disconnected");
      return;
    }
    if (this.pollOnly || this.wsFailures >= REALTIME_WS_MAX_FAILURES) {
      this.setStatus("polling");
      return;
    }
    if (this.ws?.readyState === WebSocket.OPEN) {
      this.setStatus("connected");
      return;
    }
    this.setStatus("connecting");
  }

  private setStatus(next: RealtimeStatus) {
    this.status = next;
    for (const listener of this.statusListeners) listener(next);
  }

  private tick(reason?: string) {
    if (!this.visible) return;
    for (const listener of this.listeners) {
      try {
        listener(reason);
      } catch {
      }
    }
  }

  private start() {
    if (typeof window === "undefined") return;
    this.closed = false;
    this.wsFailures = 0;
    this.opened = false;
    this.clearUpgradeProbe();
    this.syncStatus();
    this.startTransport();
  }

  private startTransport() {
    if (!this.visible || this.closed) return;
    if (this.pollOnly || this.wsFailures >= REALTIME_WS_MAX_FAILURES) {
      this.closeWebSocket();
      this.startPolling();
      this.scheduleWsUpgradeProbe();
      return;
    }
    this.clearUpgradeProbe();
    if (this.ws?.readyState === WebSocket.OPEN) {
      this.startPolling();
      return;
    }
    this.stopPolling();
    this.connectWebSocket();
  }

  private enterPollingFallback() {
    this.setStatus("polling");
    this.clearReconnect();
    this.closeWebSocket();
    this.startPolling();
    this.scheduleWsUpgradeProbe();
  }

  private connectWebSocket() {
    if (this.ws?.readyState === WebSocket.OPEN || this.ws?.readyState === WebSocket.CONNECTING) {
      return;
    }
    this.closeWebSocket();
    this.setStatus("connecting");

    try {
      const socket = new WebSocket(resolveWsUrl(this.topic));
      this.ws = socket;

      socket.onopen = () => {
        if (this.closed || this.ws !== socket) return;
        const reconnect = this.opened;
        this.opened = true;
        this.wsFailures = 0;
        this.clearUpgradeProbe();
        this.setStatus("connected");
        this.startPing();
        this.startPolling();
        if (reconnect) this.tick("poll");
      };

      socket.onmessage = (event) => {
        if (this.closed || this.ws !== socket) return;
        try {
          const data = JSON.parse(String(event.data)) as WsPayload;
          if (!data.topic || data.topic === this.topic) {
            this.tick(data.payload?.full_refresh === true ? "poll" : data.payload?.reason);
          }
        } catch {
          this.tick();
        }
      };

      socket.onerror = () => {
      };

      socket.onclose = () => {
        if (this.closed || this.ws !== socket) return;
        this.ws = null;
        this.stopPing();
        this.wsFailures += 1;
        if (this.wsFailures >= REALTIME_WS_MAX_FAILURES) {
          this.enterPollingFallback();
          return;
        }
        this.scheduleReconnect();
      };
    } catch {
      this.wsFailures = REALTIME_WS_MAX_FAILURES;
      this.enterPollingFallback();
    }
  }

  private scheduleReconnect() {
    if (this.closed || !this.visible || this.pollOnly) return;
    if (this.wsFailures >= REALTIME_WS_MAX_FAILURES) return;
    if (this.reconnectId) return;
    this.setStatus("connecting");
    const exp = Math.max(0, this.wsFailures - 1);
    const delay = Math.min(
      REALTIME_WS_RECONNECT_BASE_MS * 2 ** exp,
      REALTIME_WS_RECONNECT_MAX_MS,
    );
    this.reconnectId = setTimeout(() => {
      this.reconnectId = null;
      this.startTransport();
    }, delay);
  }

  private scheduleWsUpgradeProbe() {
    if (this.pollOnly || this.closed || !this.visible) return;
    if (this.wsFailures < REALTIME_WS_MAX_FAILURES) return;
    if (this.upgradeProbeId) return;
    this.upgradeProbeId = setTimeout(() => {
      this.upgradeProbeId = null;
      if (this.closed || !this.visible || this.refCount === 0 || this.pollOnly) return;
      if (this.wsFailures < REALTIME_WS_MAX_FAILURES) return;
      this.wsFailures = 0;
      this.stopPolling();
      this.startTransport();
    }, REALTIME_WS_UPGRADE_PROBE_MS);
  }

  private clearReconnect() {
    if (!this.reconnectId) return;
    clearTimeout(this.reconnectId);
    this.reconnectId = null;
  }

  private clearUpgradeProbe() {
    if (!this.upgradeProbeId) return;
    clearTimeout(this.upgradeProbeId);
    this.upgradeProbeId = null;
  }

  private startPing() {
    this.stopPing();
    this.pingId = setInterval(() => {
      if (this.ws?.readyState === WebSocket.OPEN) {
        try {
          this.ws.send("ping");
        } catch {
        }
      }
    }, 25_000);
  }

  private stopPing() {
    if (!this.pingId) return;
    clearInterval(this.pingId);
    this.pingId = null;
  }

  private startPolling() {
    if (this.pollId || !this.visible || this.closed) return;
    if (this.ws?.readyState !== WebSocket.OPEN) this.setStatus("polling");
    this.pollId = setInterval(() => this.tick("poll"), this.pollIntervalMs);
  }

  private stopPolling() {
    if (!this.pollId) return;
    clearInterval(this.pollId);
    this.pollId = null;
  }

  private closeWebSocket() {
    this.clearReconnect();
    this.stopPing();
    if (!this.ws) return;
    const socket = this.ws;
    this.ws = null;
    socket.onopen = null;
    socket.onmessage = null;
    socket.onerror = null;
    socket.onclose = null;
    try {
      socket.close();
    } catch {
    }
  }

  private shutdown() {
    this.closed = true;
    this.stopPolling();
    this.clearUpgradeProbe();
    this.closeWebSocket();
    this.setStatus("disconnected");
  }
}

const channels = new Map<string, TopicChannel>();
let lifecycleBound = false;

function bindLifecycle() {
  if (lifecycleBound || typeof window === "undefined") return;
  lifecycleBound = true;

  const syncVisibility = () => {
    const visible = document.visibilityState === "visible";
    for (const channel of channels.values()) channel.setPageVisible(visible);
  };
  document.addEventListener("visibilitychange", syncVisibility);
  syncVisibility();

  window.addEventListener("online", () => {
    for (const channel of channels.values()) channel.onNetworkOnline();
  });
  window.addEventListener("offline", () => {
    for (const channel of channels.values()) channel.onNetworkOffline();
  });
}

export function subscribeRealtime(
  topic: string,
  onTick: TickListener,
  onStatus: StatusListener,
  pollIntervalMs = REALTIME_POLL_FALLBACK_MS,
): () => void {
  bindLifecycle();
  const key = `${topic}:${pollIntervalMs}`;
  let channel = channels.get(key);
  if (!channel) {
    channel = new TopicChannel(topic, pollIntervalMs);
    channels.set(key, channel);
  }
  return channel.subscribe(onTick, onStatus);
}
