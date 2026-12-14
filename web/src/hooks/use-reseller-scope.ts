"use client";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useRealtime } from "@/hooks/use-realtime";
import { resellersApi } from "@/lib/api/endpoints";
import { actorCacheKey, currentActorCacheKey } from "@/lib/auth/query-cache";
import { invalidateOnRealtimeEvent, isPassiveRealtimeReason } from "@/lib/realtime-config";
import { emptyResellerAllowed } from "@/lib/reseller-scope";
import type { ResellerSelfRead } from "@/types/api";

export function useResellerScope({ refreshQuota = false }: { refreshQuota?: boolean } = {}): {
  isReseller: boolean;
  allowedProtocols: string[] | null;
  scopeReady: boolean;
  me: ResellerSelfRead | null;
} {
  const session = useAdminSession();
  const queryClient = useQueryClient();
  const isReseller = session?.role === "reseller";
  const actor = session ? actorCacheKey(session) : currentActorCacheKey();
  const query = useQuery({
    queryKey: ["reseller-me", actor],
    queryFn: () => resellersApi.me(),
    enabled: isReseller,
    staleTime: 30_000,
    refetchOnMount: refreshQuota,
    refetchInterval: refreshQuota ? 30_000 : false,
    refetchIntervalInBackground: false,
  });

  useRealtime(
    "users",
    (reason) => {
      if (!isReseller || isPassiveRealtimeReason(reason)) return;
      invalidateOnRealtimeEvent(queryClient, ["reseller-me"], reason);
    },
    undefined,
    isReseller,
  );

  if (!isReseller) {
    return { isReseller: false, allowedProtocols: null, scopeReady: true, me: null };
  }

  return {
    isReseller: true,
    allowedProtocols: query.data?.allowed_protocols ?? emptyResellerAllowed(),
    scopeReady: Boolean(query.data) || query.isError,
    me: query.data ?? null,
  };
}
