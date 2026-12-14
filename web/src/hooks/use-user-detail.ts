"use client";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { sessionsApi, trafficApi, usersApi } from "@/lib/api/endpoints";
import { userExportNodesKey } from "@/lib/export-prefetch";
import {
  LIVE_POLL_MS,
  QUERY_STALE_MS,
  USER_SYNC_POLL_MS,
  invalidateOnRealtimeEvent,
  isFullRefreshRealtimeReason,
  isPassiveRealtimeReason,
} from "@/lib/realtime-config";
import { userSyncInFlight } from "@/lib/user-sync-hint";
import { useRealtime } from "@/hooks/use-realtime";
import type { CursorPage, User } from "@/types/api";

function userFromListCache(queryClient: ReturnType<typeof useQueryClient>, userId: number): User | undefined {
  const pages = queryClient.getQueriesData<CursorPage<User>>({ queryKey: ["users", "page"] });
  for (const [, data] of pages) {
    const found = data?.items?.find((item) => item.id === userId);
    if (found) return found;
  }
  return undefined;
}

export function useUserDetail(userId: number, options?: { paused?: boolean }) {
  const paused = options?.paused ?? false;
  const enabled = Number.isFinite(userId) && userId > 0;
  const queryClient = useQueryClient();

  const userQuery = useQuery({
    queryKey: ["users", userId],
    queryFn: () => usersApi.get(userId),
    enabled,
    staleTime: QUERY_STALE_MS,
    refetchInterval: (q) => {
      if (!enabled) return false;
      return userSyncInFlight(q.state.data) ? Math.min(USER_SYNC_POLL_MS, LIVE_POLL_MS) : LIVE_POLL_MS;
    },
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: true,
    refetchOnMount: (q) => (userSyncInFlight(q.state.data) ? "always" : true),
    placeholderData: () => userFromListCache(queryClient, userId),
  });

  const nodesQuery = useQuery({
    queryKey: userExportNodesKey(userId),
    queryFn: () => usersApi.listNodes(userId),
    enabled,
    staleTime: QUERY_STALE_MS,
    refetchInterval: false,
    refetchOnWindowFocus: true,
  });

  const sessionsQuery = useQuery({
    queryKey: ["sessions", "user", userId],
    queryFn: () => sessionsApi.list({ user_id: userId, active_only: true, limit: 500 }),
    enabled,
    staleTime: QUERY_STALE_MS,
    refetchInterval: enabled ? LIVE_POLL_MS : false,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: true,
  });

  const trafficQuery = useQuery({
    queryKey: ["traffic", "user", userId],
    queryFn: () => trafficApi.userReport(userId),
    enabled,
    staleTime: QUERY_STALE_MS,
    refetchInterval: false,
    refetchOnWindowFocus: true,
  });

  const { status: realtimeStatus } = useRealtime(
    "users",
    (reason) => {
      if (paused || !enabled || isPassiveRealtimeReason(reason)) return;
      invalidateOnRealtimeEvent(queryClient, ["users", userId], reason);
      invalidateOnRealtimeEvent(queryClient, ["traffic", "user", userId], reason);
      invalidateOnRealtimeEvent(queryClient, userExportNodesKey(userId), reason);
    },
    undefined,
    enabled && !paused,
  );

  useRealtime(
    "sessions",
    (reason) => {
      if (paused || !enabled || isPassiveRealtimeReason(reason)) return;
      if (!reason?.startsWith("session_") && !isFullRefreshRealtimeReason(reason)) return;
      invalidateOnRealtimeEvent(queryClient, ["sessions", "user", userId], reason);
      invalidateOnRealtimeEvent(queryClient, ["users", userId], reason);
    },
    undefined,
    enabled && !paused,
  );

  useRealtime(
    "traffic",
    (reason) => {
      if (paused || !enabled || isPassiveRealtimeReason(reason)) return;
      invalidateOnRealtimeEvent(queryClient, ["users", userId], reason);
      invalidateOnRealtimeEvent(queryClient, ["traffic", "user", userId], reason);
    },
    undefined,
    enabled && !paused,
  );

  async function refresh() {
    await Promise.all([
      userQuery.refetch(),
      nodesQuery.refetch(),
      sessionsQuery.refetch(),
      trafficQuery.refetch(),
    ]);
  }

  return {
    userQuery,
    nodesQuery,
    sessionsQuery,
    trafficQuery,
    realtimeStatus,
    refresh,
    isFetching:
      userQuery.isFetching ||
      nodesQuery.isFetching ||
      sessionsQuery.isFetching ||
      trafficQuery.isFetching,
  };
}
