"use client";

import { useQuery } from "@tanstack/react-query";
import { settingsApi } from "@/lib/api/endpoints";

export function usePanelSettings(enabled = true) {
  return useQuery({
    queryKey: ["settings", "panel"],
    queryFn: settingsApi.panel,
    staleTime: 300_000,
    refetchOnMount: true,
    refetchOnWindowFocus: false,
    enabled,
  });
}
