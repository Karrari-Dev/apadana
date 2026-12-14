"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useLayoutEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { usePathname, useRouter } from "next/navigation";
import { settingsApi } from "@/lib/api/endpoints";
import {
  isReservedPanelRoot,
  panelPath,
  prefixFromPathname,
  readCachedPanelPrefix,
  stripPanelPrefix,
  syncPrefixedAddressBar,
  writeCachedPanelPrefix,
} from "@/lib/panel-path";
import {
  isSubscriptionPortalPath,
  readCachedSubscriptionPrefix,
} from "@/lib/subscription-path";
import { isLoginRedirectSuppressed } from "@/lib/suppress-login-redirect";
import { consumePendingRebindLogin, clearPendingRebindLogin } from "@/lib/panel-rebind";
import { isStaticUi } from "@/lib/static-ui";
import { GO_BACKEND } from "@/lib/go-capabilities";

function onAdminPageBoot(): void {
  if (typeof window === "undefined") return;
  const pendingPort = sessionStorage.getItem("apadana_port_pending");
  if (pendingPort && pendingPort === window.location.port) {
    sessionStorage.removeItem("apadana_port_pending");
    const csrf = sessionStorage.getItem("apadana_csrf");
    void fetch("/api/v1/settings/panel/port/commit", {
      method: "POST",
      credentials: "same-origin",
      headers: csrf ? { "X-CSRF-Token": csrf } : {},
    });
  }
  const path = window.location.pathname.replace(/\/+$/, "") || "/";
  if (path === "/login" || path.endsWith("/login")) {
    clearPendingRebindLogin();
    return;
  }
  consumePendingRebindLogin();
}

if (typeof window !== "undefined") {
  onAdminPageBoot();
}

type PanelPrefixContextValue = {
  prefix: string;
  ready: boolean;
  setPrefix: (value: string) => void;
  path: (route: string) => string;
  publicPath: (route: string) => string;
};

const PanelPrefixContext = createContext<PanelPrefixContextValue>({
  prefix: "",
  ready: false,
  setPrefix: () => undefined,
  path: panelPath,
  publicPath: panelPath,
});

function normalizeInternalRoute(route: string): string {
  const raw = (route || "/").trim() || "/";
  const withSlash = raw.startsWith("/") ? raw : `/${raw}`;
  return withSlash.replace(/\/{2,}/g, "/") || "/";
}

function splitRoute(route: string): { pathname: string; search: string; hash: string } {
  const raw = normalizeInternalRoute(route);
  const hashIdx = raw.indexOf("#");
  const hash = hashIdx >= 0 ? raw.slice(hashIdx) : "";
  const withoutHash = hashIdx >= 0 ? raw.slice(0, hashIdx) : raw;
  const qIdx = withoutHash.indexOf("?");
  const search = qIdx >= 0 ? withoutHash.slice(qIdx) : "";
  let pathname = qIdx >= 0 ? withoutHash.slice(0, qIdx) : withoutHash;
  if (isStaticUi() && pathname !== "/" && !pathname.endsWith("/")) {
    pathname = `${pathname}/`;
  }
  return { pathname, search, hash };
}


export function PanelPrefixProvider({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const [prefix, setPrefixState] = useState(() => {
    if (typeof window !== "undefined") {
      const cached = readCachedPanelPrefix();
      if (cached && isReservedPanelRoot(cached)) writeCachedPanelPrefix("");
      const boot = (window as Window & { __APADANA_PUBLIC_PREFIX__?: string }).__APADANA_PUBLIC_PREFIX__;
      if (boot && !isReservedPanelRoot(boot)) writeCachedPanelPrefix(boot);
      const fromUrl = prefixFromPathname(window.location.pathname);
      if (fromUrl) writeCachedPanelPrefix(fromUrl);
    }
    return readCachedPanelPrefix();
  });
  const [ready, setReady] = useState(() => {
    if (typeof window === "undefined") return false;
    const boot = (window as Window & { __APADANA_PUBLIC_PREFIX__?: string }).__APADANA_PUBLIC_PREFIX__;
    if (boot && !isReservedPanelRoot(boot)) return true;
    return Boolean(readCachedPanelPrefix() || prefixFromPathname(window.location.pathname));
  });

  useEffect(() => {
    if (GO_BACKEND) { setReady(true); return; }
    const onSubscriptionPortal =
      typeof window !== "undefined" &&
      isSubscriptionPortalPath(
        window.location.pathname,
        readCachedSubscriptionPrefix(),
        readCachedPanelPrefix(),
      );

    if (onSubscriptionPortal) {
      setReady(true);
      return;
    }

    if (readCachedPanelPrefix() || (typeof window !== "undefined" && prefixFromPathname(window.location.pathname))) {
      setReady(true);
    }
    let cancelled = false;
    (async () => {
      try {
        const data = await settingsApi.panelPublic();
        if (cancelled) return;
        if (
          typeof window !== "undefined" &&
          isSubscriptionPortalPath(
            window.location.pathname,
            readCachedSubscriptionPrefix(),
            data.path_prefix ?? "",
          )
        ) {
          setReady(true);
          return;
        }
        const next = (data.path_prefix ?? "").trim().replace(/^\/+|\/+$/g, "").toLowerCase();
        if (next) {
          writeCachedPanelPrefix(next);
          setPrefixState(next);
        }
      } catch {
      } finally {
        if (!cancelled) setReady(true);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  useLayoutEffect(() => {
    if (!isStaticUi() || !ready || !prefix) return;
    syncPrefixedAddressBar(prefix);
  }, [ready, prefix, pathname]);

  useEffect(() => {
    if (!isStaticUi() || !prefix) return;
    const onPop = () => syncPrefixedAddressBar(prefix);
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, [prefix]);

  const setPrefix = useCallback((value: string) => {
    const next = value.trim().replace(/^\/+|\/+$/g, "").toLowerCase();
    writeCachedPanelPrefix(next);
    setPrefixState(next);
    if (isStaticUi() && next) {
      queueMicrotask(() => syncPrefixedAddressBar(next));
    }
  }, []);

  const publicPath = useCallback(
    (route: string) => {
      const { pathname: routePath, search, hash } = splitRoute(route);
      return `${panelPath(routePath, prefix)}${search}${hash}`;
    },
    [prefix],
  );

  const path = useCallback(
    (route: string) => {
      const { pathname: routePath, search, hash } = splitRoute(route);
      if (isStaticUi()) return `${routePath}${search}${hash}`;
      return `${panelPath(routePath, prefix)}${search}${hash}`;
    },
    [prefix],
  );

  const value = useMemo(
    () => ({ prefix, ready, setPrefix, path, publicPath }),
    [prefix, ready, setPrefix, path, publicPath],
  );

  return <PanelPrefixContext.Provider value={value}>{children}</PanelPrefixContext.Provider>;
}

export function usePanelPrefix() {
  return useContext(PanelPrefixContext);
}

export function usePanelPath() {
  return useContext(PanelPrefixContext).publicPath;
}

export function useInternalPathname(): string {
  const pathname = usePathname();
  const { prefix } = usePanelPrefix();
  const effectivePrefix = prefix || readCachedPanelPrefix() || prefixFromPathname(pathname);
  return stripPanelPrefix(pathname, effectivePrefix);
}

function absolutePrefixedRoute(route: string, publicPath: (route: string) => string): string {
  const { pathname } = splitRoute(route);
  if (
    pathname === "/login" ||
    pathname === "/login/" ||
    pathname === "/setup" ||
    pathname === "/setup/"
  ) {
    return `${window.location.protocol}//${window.location.hostname}${
      window.location.port ? `:${window.location.port}` : ""
    }${publicPath(route)}`;
  }
  return publicPath(route);
}

export function usePanelRouter() {
  const router = useRouter();
  const { path, publicPath, prefix } = usePanelPrefix();

  return useMemo(
    () => ({
      push: (route: string) => {
        const { pathname } = splitRoute(route);
        if (
          isStaticUi() &&
          (pathname === "/login" ||
            pathname === "/login/" ||
            pathname === "/setup" ||
            pathname === "/setup/")
        ) {
          if (isLoginRedirectSuppressed()) return;
          window.location.assign(absolutePrefixedRoute(route, publicPath));
          return;
        }
        router.push(path(route), { scroll: false });
        if (isStaticUi() && prefix) {
          queueMicrotask(() => syncPrefixedAddressBar(prefix));
        }
      },
      replace: (route: string) => {
        const { pathname } = splitRoute(route);
        if (
          isStaticUi() &&
          (pathname === "/login" ||
            pathname === "/login/" ||
            pathname === "/setup" ||
            pathname === "/setup/")
        ) {
          if (isLoginRedirectSuppressed()) return;
          window.location.replace(absolutePrefixedRoute(route, publicPath));
          return;
        }
        router.replace(path(route), { scroll: false });
        if (isStaticUi() && prefix) {
          queueMicrotask(() => syncPrefixedAddressBar(prefix));
        }
      },
      refresh: () => router.refresh(),
      back: () => router.back(),
      path,
      publicPath,
      prefix,
    }),
    [router, path, publicPath, prefix],
  );
}
