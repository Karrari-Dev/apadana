import { hashKey, type QueryClient, type Query } from "@tanstack/react-query";

export type RealtimeStatus = "connecting" | "connected" | "polling" | "disconnected";

export const REALTIME_WS_TOPICS = new Set([
  "dashboard",
  "sessions",
  "nodes",
  "traffic",
  "users",
  "logs",
]);

export const REALTIME_POLL_FALLBACK_MS = 30_000;

export const REALTIME_WS_MAX_FAILURES = 3;

export const REALTIME_WS_UPGRADE_PROBE_MS = 120_000;

export const REALTIME_WS_RECONNECT_BASE_MS = 1_000;
export const REALTIME_WS_RECONNECT_MAX_MS = 15_000;

export const SESSIONS_POLL_SLOW_MS = 45_000;


export const HOST_METRICS_POLL_MS = 3_000;

export const QUERY_STALE_MS = 90_000;

export const LIST_QUERY_STALE_MS = 45_000;

export const USER_SYNC_POLL_MS = 3_000;

export const LIVE_QUERY_STALE_MS = 15_000;

export const LIVE_POLL_MS = 2_000;

export const LIST_REFRESH_MS = 15_000;

export const CHART_REFRESH_MS = 15_000;

export const NODES_REFRESH_MS = 10_000;

export const SUBSCRIPTION_PORTAL_POLL_MS = 5_000;

export const SUBSCRIPTION_PORTAL_STALE_MS = 2_000;

export function isPassiveRealtimeReason(reason?: string): boolean {
  return reason === "tick" || reason === "connected";
}

export function isFullRefreshRealtimeReason(reason?: string): boolean {
  return reason == null || reason === "poll" || reason === "visibility";
}

type RefreshFlight = { query: Query; dirty: boolean };
type RefreshBatch = {
  prefixes: Map<string, readonly unknown[]>;
  scheduled: boolean;
  flights: Map<string, RefreshFlight>;
};
const refreshBatches = new WeakMap<QueryClient, RefreshBatch>();
const MAX_PENDING_PREFIXES = 256;

function refreshActiveQuery(client: QueryClient, batch: RefreshBatch, query: Query): void {
  if (!query.isActive()) return;
  const previous = batch.flights.get(query.queryHash);
  if (previous?.query === query) {
    previous.dirty = true;
    return;
  }
  if (previous) batch.flights.delete(query.queryHash);
  const flight = { query, dirty: query.state.fetchStatus === "fetching" };
  batch.flights.set(query.queryHash, flight);
  void client.refetchQueries({ queryKey: query.queryKey, exact: true, type: "active" }, {
    cancelRefetch: false,
  }).catch(() => undefined).finally(() => {
    if (batch.flights.get(query.queryHash) !== flight) return;
    batch.flights.delete(query.queryHash);
    const current = client.getQueryCache().get(query.queryHash);
    if (flight.dirty && current === query && query.isActive()) refreshActiveQuery(client, batch, query);
  });
}

function flushRefreshBatch(client: QueryClient, batch: RefreshBatch): void {
  batch.scheduled = false;
  const prefixes = [...batch.prefixes.values()];
  batch.prefixes.clear();
  const active = new Map<string, Query>();
  for (const queryKey of prefixes) {
    void client.invalidateQueries({ queryKey, refetchType: "none" });
    for (const query of client.getQueryCache().findAll({ queryKey, type: "active" })) {
      active.set(query.queryHash, query);
    }
  }
  for (const query of active.values()) refreshActiveQuery(client, batch, query);
}

export function invalidateOnRealtimeEvent(
  queryClient: QueryClient,
  queryKey: readonly unknown[],
  reason?: string,
): void {
  if (isPassiveRealtimeReason(reason)) return;
  let batch = refreshBatches.get(queryClient);
  if (!batch) {
    batch = { prefixes: new Map(), scheduled: false, flights: new Map() };
    refreshBatches.set(queryClient, batch);
  }
  if (batch.prefixes.size >= MAX_PENDING_PREFIXES) flushRefreshBatch(queryClient, batch);
  batch.prefixes.set(hashKey(queryKey), queryKey);
  if (!batch.scheduled) {
    batch.scheduled = true;
    const selected = batch;
    queueMicrotask(() => flushRefreshBatch(queryClient, selected));
  }
}

export const SERVICE_RESTART_TIMEOUT_MS = 45_000;

export const REALTIME_POLL_MS = REALTIME_POLL_FALLBACK_MS;
