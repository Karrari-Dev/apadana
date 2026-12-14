"use client";

import { useEffect } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { prefetchAllPanelRoutes } from "@/lib/panel-prefetch";
import { GO_BACKEND } from "@/lib/go-capabilities";

export function NavigationWarmup() {
  const client = useQueryClient();
  const isReseller = useAdminSession()?.role === "reseller";

  useEffect(() => {
    if (GO_BACKEND) return;
    const run = () => {
      void prefetchAllPanelRoutes(client, isReseller);
    };

    if (typeof requestIdleCallback !== "undefined") {
      const id = requestIdleCallback(run, { timeout: 4_000 });
      return () => cancelIdleCallback(id);
    }

    const id = setTimeout(run, 1_500);
    return () => clearTimeout(id);
  }, [client, isReseller]);

  return null;
}
