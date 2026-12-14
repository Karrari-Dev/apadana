"use client";

import { useQuery } from "@tanstack/react-query";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { ApiError } from "@/lib/api/client";
import { nodesApi } from "@/lib/api/endpoints";
import {
  canPollNodesHealth,
  resolveNodesHealthAlertLevel,
} from "@/lib/node-health-alert";
import { canReadNodes } from "@/lib/permissions";
import type { HealthAlertLevel } from "@/lib/system-health-alert";


export function useNodesHealthAlert(): { level: HealthAlertLevel } {
  const session = useAdminSession();
  const canRead = canReadNodes(session?.permissions);
  const enabled = canPollNodesHealth({ role: session?.role, canReadNodes: canRead });

  const query = useQuery({
    queryKey: ["nodes"],
    queryFn: () => nodesApi.list(),
    staleTime: 30_000,
    refetchInterval: 60_000,
    refetchOnWindowFocus: false,
    retry: 1,
    enabled,
  });

  const forbidden =
    query.isError &&
    query.error instanceof ApiError &&
    (query.error.status === 401 || query.error.status === 403);

  return {
    level: resolveNodesHealthAlertLevel({
      role: session?.role,
      canReadNodes: canRead,
      forbidden,
      nodes: query.data,
    }),
  };
}
