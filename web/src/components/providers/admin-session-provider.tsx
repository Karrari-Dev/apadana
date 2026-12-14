"use client";

import { createContext, useContext, useEffect, useLayoutEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { usePanelRouter } from "@/components/providers/panel-prefix-provider";
import { ShellBootstrapSkeleton } from "@/components/layout/shell-bootstrap-skeleton";
import { ApiError } from "@/lib/api/client";
import { authApi } from "@/lib/api/endpoints";
import { actorCacheKey, resetPanelQueryCache } from "@/lib/auth/query-cache";
import {
  getStoredAdmin,
  hasSession,
  panelAuth,
  storeAdmin,
  storeCsrfToken,
  type AdminProfile,
} from "@/lib/auth/session";
import { isLoginRedirectSuppressed } from "@/lib/suppress-login-redirect";

const AdminSessionContext = createContext<AdminProfile | null>(null);

export function useAdminSession(): AdminProfile | null {
  return useContext(AdminSessionContext);
}

export function AdminSessionProvider({ children }: { children: React.ReactNode }) {
  const router = usePanelRouter();
  const queryClient = useQueryClient();
  const [admin, setAdmin] = useState<AdminProfile | null>(null);
  const [allowed, setAllowed] = useState(false);
  const [bootstrapped, setBootstrapped] = useState(false);
  const verificationStarted = useRef(false);
  const actorRef = useRef<string | null>(null);

  useLayoutEffect(() => {
    const stored = getStoredAdmin();
    setAdmin(stored);
    setAllowed(Boolean(stored));
    setBootstrapped(true);
    if (stored) {
      actorRef.current = actorCacheKey(stored);
    }
  }, []);

  useEffect(() => {
    if (!admin) return;
    const next = actorCacheKey(admin);
    if (actorRef.current !== null && actorRef.current !== next) {
      resetPanelQueryCache(queryClient);
      void import("@/components/providers/theme-sync")
        .then((mod) => mod.syncThemeFromServer())
        .catch(() => undefined);
    }
    actorRef.current = next;
  }, [admin, queryClient]);

  useEffect(() => {
    if (!bootstrapped) return;
    if (verificationStarted.current) return;
    verificationStarted.current = true;

    let cancelled = false;

    (async () => {
      try {
        const status = await authApi.status().catch(() => null);
        if (cancelled) return;
        if (status?.setup_required) {
          router.replace("/setup");
          return;
        }
        const me = await authApi.me();
        if (cancelled) return;
        storeAdmin(me);
        storeCsrfToken(me.csrf_token);
        setAdmin(me);
        setAllowed(true);
        void import("@/components/providers/theme-sync")
          .then((mod) => mod.syncThemeFromServer())
          .catch(() => undefined);
      } catch (err) {
        if (cancelled) return;
        if (isLoginRedirectSuppressed()) return;
        const unauthorized = err instanceof ApiError && err.status === 401;
        if (unauthorized || !hasSession()) {
          resetPanelQueryCache(queryClient);
          panelAuth.logout();
          router.replace("/login");
          return;
        }
        setAllowed(true);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [bootstrapped, router, queryClient]);

  if (!bootstrapped) {
    return <ShellBootstrapSkeleton />;
  }

  if (!allowed) {
    return <ShellBootstrapSkeleton />;
  }

  return <AdminSessionContext.Provider value={admin}>{children}</AdminSessionContext.Provider>;
}
