"use client";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { usersApi } from "@/lib/api/endpoints";
import { actorCacheKey, currentActorCacheKey } from "@/lib/auth/query-cache";
import {
  LIST_QUERY_STALE_MS,
  LIST_REFRESH_MS,
  USER_SYNC_POLL_MS,
  invalidateOnRealtimeEvent,
  isFullRefreshRealtimeReason,
  isPassiveRealtimeReason,
} from "@/lib/realtime-config";
import { usersListQueryKey, type UsersListQueryParams } from "@/lib/users-list-filters";
import { usersHaveInFlightSync, usersSyncPollIntervalMs } from "@/lib/user-sync-hint";
import { useRealtime } from "@/hooks/use-realtime";

export type UsersListParams = UsersListQueryParams;

export function useUsersList(params: UsersListParams, options?: { paused?: boolean }) {
  const paused = options?.paused ?? false;
  const queryClient = useQueryClient();
  const session = useAdminSession();
  const actor = session ? actorCacheKey(session) : currentActorCacheKey();
  const queryKey = usersListQueryKey(params, actor);

  const query = useQuery({
    queryKey,
    queryFn: () => usersApi.list(params),
    staleTime: LIST_QUERY_STALE_MS,
    refetchInterval: (q) => paused ? false : usersSyncPollIntervalMs(q.state.data?.items, USER_SYNC_POLL_MS) || LIST_REFRESH_MS,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: (q) => usersHaveInFlightSync(q.state.data?.items),
    refetchOnMount: (q) => (usersHaveInFlightSync(q.state.data?.items) ? "always" : true),
  });

  const { status } = useRealtime(
    "users",
    (reason) => {
      if (paused || isPassiveRealtimeReason(reason)) return;
      invalidateOnRealtimeEvent(queryClient, ["users", "page"], reason);
    },
    undefined,
    !paused,
  );

  useRealtime(
    "traffic",
    (reason) => {
      if (paused || isPassiveRealtimeReason(reason)) return;
      invalidateOnRealtimeEvent(queryClient, ["users", "page"], reason);
    },
    undefined,
    !paused,
  );

  useRealtime(
    "sessions",
    (reason) => {
      if (paused || isPassiveRealtimeReason(reason)) return;
      if (!reason?.startsWith("session_") && !isFullRefreshRealtimeReason(reason)) return;
      invalidateOnRealtimeEvent(queryClient, ["sessions", "online-user-ids"], reason);
      invalidateOnRealtimeEvent(queryClient, ["sessions", "online-counts"], reason);
    },
    undefined,
    !paused,
  );

  return { ...query, realtimeStatus: status };
}
