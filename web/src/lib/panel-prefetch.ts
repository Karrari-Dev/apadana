import type { QueryClient } from "@tanstack/react-query";
import {
  auditApi,
  apiKeysApi,
  eventsApi,
  nodesApi,
  resellersApi,
  sessionsApi,
  settingsApi,
  trafficApi,
  usersApi,
} from "@/lib/api/endpoints";
import { currentActorCacheKey } from "@/lib/auth/query-cache";

import { QUERY_STALE_MS } from "@/lib/realtime-config";
import { usersListQueryKey } from "@/lib/users-list-filters";

const FRESH_MS = QUERY_STALE_MS;
const USERS_PAGE_SIZE = 50;

export const ALL_PANEL_ROUTES = [
  "/dashboard",
  "/users",
  "/sessions",
  "/nodes",
  "/traffic",
  "/api-docs",
  "/api-keys",
  "/resellers",
  "/logs",
  "/settings",
] as const;

export function prefetchAllPanelRoutes(
  client: QueryClient,
  isReseller = false,
): Promise<PromiseSettledResult<unknown>[]> {
  return Promise.allSettled(ALL_PANEL_ROUTES.map((route) => prefetchPanelRoute(client, route, isReseller)));
}

export function prefetchPanelRoute(
  client: QueryClient,
  route: string,
  isReseller = false,
): Promise<unknown> {
  const root = `/${route.split("?")[0].split("/").filter(Boolean)[0] ?? "dashboard"}`;
  const actor = currentActorCacheKey();
  const jobs: Promise<unknown>[] = [];
  const prefetch = <T>(
    queryKey: readonly unknown[],
    queryFn: () => Promise<T>,
    staleTime = FRESH_MS,
  ) => {
    jobs.push(client.prefetchQuery({ queryKey, queryFn, staleTime }));
  };

  if (root === "/dashboard") {
    prefetch(["traffic", "summary", actor], trafficApi.summary);
    if (isReseller) {
      prefetch(["sessions", "online-counts", actor], sessionsApi.onlineCounts);
    } else {
      prefetch(["nodes"], nodesApi.list);
      prefetch(["sessions", "online-user-ids", actor], sessionsApi.onlineUserIds);
      prefetch(["sessions", "live", true, 50, actor], () =>
        sessionsApi.list({ active_only: true, limit: 50 }),
      );
    }
  } else if (root === "/users") {
    prefetch(
      usersListQueryKey({ limit: USERS_PAGE_SIZE, offset: 0 }, actor),
      () => usersApi.list({ limit: USERS_PAGE_SIZE, offset: 0 }),
    );
    prefetch(["sessions", "online-counts", actor], sessionsApi.onlineCounts);
    prefetch(isReseller ? ["reseller-nodes"] : ["nodes"], isReseller ? resellersApi.meNodes : nodesApi.list);
  } else if (root === "/sessions") {
    prefetch(isReseller ? ["reseller-nodes"] : ["nodes"], isReseller ? resellersApi.meNodes : nodesApi.list);
    prefetch(["sessions", "page", actor], () => sessionsApi.list({ active_only: true, limit: 50 }));
  } else if (root === "/nodes") {
    prefetch(["nodes"], nodesApi.list);
    prefetch(["sessions", "online-user-ids", actor], sessionsApi.onlineUserIds);
    prefetch(["sessions", "by-node"], () => sessionsApi.statsByNode());
  } else if (root === "/traffic") {
    prefetch(["traffic", "analytics", "daily", actor], () => trafficApi.analytics("daily"));
  } else if (root === "/settings") {
    prefetch(["settings", "panel"], settingsApi.panel, 300_000);
  } else if (root === "/logs") {
    prefetch(["panel-events", "recent"], () => eventsApi.list({ limit: 5 }));
    prefetch(["panel-events", "summary", 24], () => eventsApi.summary(24));
    prefetch(["audit-logs", "recent"], () => auditApi.list({ limit: 5 }));
  } else if (root === "/api-keys" || root === "/api-docs") {
    prefetch(["api-keys"], apiKeysApi.list);
  }

  return Promise.allSettled(jobs);
}
