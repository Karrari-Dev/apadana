"use client";

import { createContext, useContext, useLayoutEffect, useMemo, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { useI18n } from "@/components/providers/i18n-provider";
import { fetchDisplayTimePublic } from "@/lib/display-time-api";
import { GO_BACKEND } from "@/lib/go-capabilities";
import {
  getDisplayPrefs,
  normalizeDisplayCalendar,
  normalizeDisplayTimezone,
  setDisplayPrefs,
  type DisplayTimePrefs,
} from "@/lib/display-time";

const DisplayTimeContext = createContext<DisplayTimePrefs>(getDisplayPrefs());

export function DisplayTimeProvider({ children }: { children: ReactNode }) {
  const { locale } = useI18n();
  const query = useQuery({
    queryKey: ["settings", "display-time"],
    queryFn: fetchDisplayTimePublic,
    enabled: !GO_BACKEND,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
  });

  const prefs = useMemo<DisplayTimePrefs>(() => {
    const cached = getDisplayPrefs();
    return {
      calendar: query.data?.display_calendar
        ? normalizeDisplayCalendar(query.data.display_calendar)
        : cached.calendar,
      timezone: query.data?.display_timezone
        ? normalizeDisplayTimezone(query.data.display_timezone)
        : cached.timezone,
      locale,
    };
  }, [locale, query.data?.display_calendar, query.data?.display_timezone]);

  const current = getDisplayPrefs();
  if (
    current.calendar !== prefs.calendar ||
    current.timezone !== prefs.timezone ||
    current.locale !== prefs.locale
  ) {
    setDisplayPrefs(prefs);
  }

  useLayoutEffect(() => {
    setDisplayPrefs(prefs);
  }, [prefs]);

  return <DisplayTimeContext.Provider value={prefs}>{children}</DisplayTimeContext.Provider>;
}

export function useDisplayTime(): DisplayTimePrefs {
  return useContext(DisplayTimeContext);
}
