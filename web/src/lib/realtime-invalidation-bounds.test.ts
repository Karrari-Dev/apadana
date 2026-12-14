import { QueryClient, QueryObserver } from "@tanstack/react-query";
import { afterEach, expect, it, vi } from "vitest";
import { invalidateOnRealtimeEvent } from "./realtime-config";

const clients: QueryClient[] = [];
const stops: Array<() => void> = [];
const settle = async () => { for (let i = 0; i < 5; i++) await Promise.resolve(); };
afterEach(() => { stops.splice(0).forEach((stop) => stop()); clients.splice(0).forEach((client) => client.clear()); });

it("coalesces overlapping topic invalidations into one active query refresh", async () => {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } }); clients.push(client);
  const read = vi.fn().mockResolvedValue([]);
  const observer = new QueryObserver(client, { queryKey: ["sessions", "online-counts", "admin:1"], queryFn: read });
  stops.push(observer.subscribe(() => undefined)); await settle(); read.mockClear();
  for (let i = 0; i < 8; i++) {
    invalidateOnRealtimeEvent(client, ["sessions"], "session_connect");
    invalidateOnRealtimeEvent(client, ["sessions", "online-counts"], "session_connect");
  }
  await settle();
  expect(read).toHaveBeenCalledOnce();
});
it("does not fetch inactive pages or react to passive ticks", async () => {
  const client = new QueryClient(); clients.push(client);
  const read = vi.fn().mockResolvedValue([]);
  await client.fetchQuery({ queryKey: ["users", "page", "old"], queryFn: read }); read.mockClear();
  invalidateOnRealtimeEvent(client, ["users"], "traffic_ingest");
  invalidateOnRealtimeEvent(client, ["users"], "tick");
  await settle(); expect(read).not.toHaveBeenCalled();
});
