"use client";

import { useCallback } from "react";
import { usePathname, useSearchParams } from "next/navigation";
import { usePanelPrefix, usePanelRouter } from "@/components/providers/panel-prefix-provider";
import { stripPanelPrefix } from "@/lib/panel-path";

export function useUrlFilters<T extends Record<string, string>>(defaults: T) {
  const router = usePanelRouter();
  const pathname = usePathname();
  const { prefix } = usePanelPrefix();
  const internalPath = stripPanelPrefix(pathname, prefix);
  const searchParams = useSearchParams();

  const filters = { ...defaults };
  for (const key of Object.keys(defaults)) {
    const v = searchParams.get(key);
    if (v != null && v !== "") (filters as Record<string, string>)[key] = v;
  }

  const setFilters = useCallback(
    (patch: Partial<T>, opts?: { resetKeys?: string[]; replace?: boolean }) => {
      const p = new URLSearchParams(searchParams.toString());
      if (typeof window !== "undefined" && !p.has("tab")) {
        const liveTab = new URLSearchParams(window.location.search).get("tab");
        if (liveTab) p.set("tab", liveTab);
      }
      for (const [key, value] of Object.entries(patch)) {
        const def = defaults[key as keyof T];
        if (value == null || value === "" || value === def) p.delete(key);
        else p.set(key, String(value));
      }
      for (const key of opts?.resetKeys ?? []) p.delete(key);
      const qs = p.toString();
      const destination = qs ? `${internalPath}?${qs}` : internalPath;
      if (opts?.replace) router.replace(destination);
      else router.push(destination);
    },
    [router, internalPath, searchParams, defaults],
  );

  return { filters, setFilters };
}
