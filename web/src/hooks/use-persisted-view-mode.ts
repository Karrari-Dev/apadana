"use client";

import { useCallback, useEffect, useState } from "react";

export type ViewMode = "grid" | "table";

export function usePersistedViewMode(storageKey: string, defaultMode: ViewMode = "grid") {
  const [mode, setModeState] = useState<ViewMode>(defaultMode);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    try {
      const stored = localStorage.getItem(storageKey) as ViewMode | null;
      if (stored === "grid" || stored === "table") setModeState(stored);
    } catch {
    }
    setReady(true);
  }, [storageKey]);

  const setMode = useCallback(
    (next: ViewMode) => {
      setModeState(next);
      try {
        localStorage.setItem(storageKey, next);
      } catch {
      }
    },
    [storageKey],
  );

  return { mode, setMode, ready };
}
