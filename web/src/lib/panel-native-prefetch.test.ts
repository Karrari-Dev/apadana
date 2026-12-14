import { QueryClient } from "@tanstack/react-query";
import { afterEach, expect, it, vi } from "vitest";

const calls = vi.hoisted(() => ({ protocols: vi.fn(), panel: vi.fn() }));
vi.mock("@/lib/api/endpoints", () => ({
  settingsApi: { protocols: calls.protocols, panel: calls.panel },
  auditApi: { list: vi.fn() }, apiKeysApi: { list: vi.fn() },
  eventsApi: { list: vi.fn(), summary: vi.fn() },
  nodesApi: { list: vi.fn() }, resellersApi: { list: vi.fn(), me: vi.fn(), meNodes: vi.fn() },
  sessionsApi: { list: vi.fn(), onlineCounts: vi.fn(), onlineUserIds: vi.fn() },
  trafficApi: { summary: vi.fn(), analytics: vi.fn() },   usersApi: { list: vi.fn() },
}));
import { prefetchAllPanelRoutes, prefetchPanelRoute } from "./panel-prefetch";

afterEach(() => vi.clearAllMocks());
it("navigation warmup never reads native protocol settings or shared keys", async () => {
  const client = new QueryClient();
  calls.panel.mockResolvedValue({ title: "synthetic" });
  calls.protocols.mockResolvedValue({ protocols: [] });
  await prefetchAllPanelRoutes(client);
  expect(calls.panel).toHaveBeenCalledOnce();
  expect(calls.protocols).not.toHaveBeenCalled();
  client.clear();
});
it("hovering settings only warms ordinary panel settings", async () => {
  const client = new QueryClient();
  await prefetchPanelRoute(client, "/settings");
  expect(calls.protocols).not.toHaveBeenCalled();
  expect(calls.panel).toHaveBeenCalledOnce();
  client.clear();
});
