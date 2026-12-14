"use client";

import { useQuery, useQueryClient, keepPreviousData } from "@tanstack/react-query";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { sessionsApi } from "@/lib/api/endpoints";
import { actorCacheKey, currentActorCacheKey } from "@/lib/auth/query-cache";
import {
  LIVE_POLL_MS,
  LIVE_QUERY_STALE_MS,
  REALTIME_POLL_FALLBACK_MS,
  SESSIONS_POLL_SLOW_MS,
  invalidateOnRealtimeEvent,
  isPassiveRealtimeReason,
} from "@/lib/realtime-config";
import { useRealtime } from "@/hooks/use-realtime";

function useActorKey(): string {
  const session = useAdminSession();
  return session ? actorCacheKey(session) : currentActorCacheKey();
}

export function useLiveSessions(
  activeOnly = true,
  options?: { paused?: boolean; slowPoll?: boolean; limit?: number },
) {
  const paused = options?.paused ?? false;
  const slowPoll = options?.slowPoll ?? false;
  const limit = options?.limit ?? 500;
  const staleMs = slowPoll ? SESSIONS_POLL_SLOW_MS : LIVE_QUERY_STALE_MS;
  const queryClient = useQueryClient();
  const actor = useActorKey();
  const sessionsKey = ["sessions", "live", activeOnly, limit, actor] as const;

  const query = useQuery({
    queryKey: sessionsKey,
    queryFn: () => sessionsApi.list({ active_only: activeOnly, limit }),
    staleTime: staleMs,
    refetchInterval: paused ? false : LIVE_POLL_MS,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: true,
    refetchOnReconnect: true,
    placeholderData: keepPreviousData,
  });

  const { status } = useRealtime(
    "sessions",
    (reason) => {
      if (paused || isPassiveRealtimeReason(reason)) return;
      invalidateOnRealtimeEvent(queryClient, ["sessions", "live"], reason);
    },
    REALTIME_POLL_FALLBACK_MS,
    !paused,
  );

  return { ...query, realtimeStatus: status };
}

export function useOnlineUserIds(options?: { paused?: boolean; ids?: readonly number[] }) {
  const paused = options?.paused ?? false;
  const ids = options?.ids;
  const scoped = ids != null;
  const queryClient = useQueryClient();
  const actor = useActorKey();
  const onlineIdsKey = ["sessions", "online-user-ids", actor, scoped ? ids.join(",") : "all"] as const;

  const query = useQuery({
    queryKey: onlineIdsKey,
    queryFn: () => sessionsApi.onlineUserIds(scoped ? ids ?? [] : undefined),
    enabled: !paused && (!scoped || (ids?.length ?? 0) > 0),
    staleTime: LIVE_QUERY_STALE_MS,
    refetchInterval: paused ? false : LIVE_POLL_MS,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: true,
    refetchOnReconnect: true,
    placeholderData: keepPreviousData,
  });

  const { status } = useRealtime(
    "sessions",
    (reason) => {
      if (paused || isPassiveRealtimeReason(reason)) return;
      invalidateOnRealtimeEvent(queryClient, ["sessions", "online-user-ids"], reason);
    },
    REALTIME_POLL_FALLBACK_MS,
    !paused,
  );

  return { ...query, realtimeStatus: status };
}

export function useOnlineSessionCounts(options?: { paused?: boolean }) {
  const paused = options?.paused ?? false;
  const queryClient = useQueryClient();
  const actor = useActorKey();
  const countsKey = ["sessions", "online-counts", actor] as const;

  const query = useQuery({
    queryKey: countsKey,
    queryFn: () => sessionsApi.onlineCounts(),
    staleTime: LIVE_QUERY_STALE_MS,
    refetchInterval: paused ? false : LIVE_POLL_MS,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: true,
    refetchOnReconnect: true,
    placeholderData: keepPreviousData,
  });

  const { status } = useRealtime(
    "sessions",
    (reason) => {
      if (paused || isPassiveRealtimeReason(reason)) return;
      invalidateOnRealtimeEvent(queryClient, ["sessions", "online-counts"], reason);
    },
    REALTIME_POLL_FALLBACK_MS,
    !paused,
  );

  return { ...query, realtimeStatus: status };
}
