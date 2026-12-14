"use client";

import { useCallback, useEffect, useState } from "react";

export const SIDEBAR_COLLAPSED_KEY = "apadana-sidebar-collapsed";

export function useSidebarCollapsed() {
  const [collapsed, setCollapsed] = useState(false);

  useEffect(() => {
    setCollapsed(document.documentElement.classList.contains("sidebar-collapsed"));
  }, []);

  const toggle = useCallback(() => {
    setCollapsed((prev) => {
      const next = !prev;
      document.documentElement.classList.toggle("sidebar-collapsed", next);
      try {
        window.localStorage.setItem(SIDEBAR_COLLAPSED_KEY, next ? "1" : "0");
      } catch {
      }
      return next;
    });
  }, []);

  return { collapsed, toggle };
}
