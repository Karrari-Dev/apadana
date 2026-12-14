"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";
import { navItems, visibleNavItems } from "@/components/layout/nav-items";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { usePanelPath } from "@/components/providers/panel-prefix-provider";
import { getStoredAdmin } from "@/lib/auth/session";
import { GO_BACKEND } from "@/lib/go-capabilities";


export function RouteChunkPrefetch() {
  const router = useRouter();
  const path = usePanelPath();
  const session = useAdminSession();
  const permissions = session?.permissions ?? getStoredAdmin()?.permissions;
  const role = session?.role;
  const sessionPermissions = session?.permissions;

  useEffect(() => {
    if (GO_BACKEND) return;
    let cancelled = false;

    const prefetchRoutes = () => {
      if (cancelled) return;
      for (const item of visibleNavItems(permissions, role)) {
        router.prefetch(path(item.href));
      }
      router.prefetch(path("/settings"));
    };

    prefetchRoutes();

    const idleWindow = window as Window & {
      requestIdleCallback?: (callback: () => void, options?: { timeout: number }) => number;
      cancelIdleCallback?: (id: number) => void;
    };
    if (idleWindow.requestIdleCallback) {
      const id = idleWindow.requestIdleCallback(prefetchRoutes, { timeout: 800 });
      return () => {
        cancelled = true;
        idleWindow.cancelIdleCallback?.(id);
      };
    }

    const id = globalThis.setTimeout(prefetchRoutes, 100);
    return () => {
      cancelled = true;
      globalThis.clearTimeout(id);
    };
  }, [router, path, permissions, role]);

  useEffect(() => {
    if (GO_BACKEND) return;
    if (!sessionPermissions?.length) return;
    for (const item of navItems) {
      if (visibleNavItems(sessionPermissions, role).some((v) => v.href === item.href)) {
        router.prefetch(path(item.href));
      }
    }
  }, [router, path, sessionPermissions, role]);

  return null;
}
