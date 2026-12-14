import {
  isSubscriptionPortalPath,
  readCachedSubscriptionPrefix,
} from "@/lib/subscription-path";

const STORAGE_KEY = "apadana_panel_prefix";
const COOKIE_KEY = "apadana_panel_prefix";

const RESERVED_ROOTS = new Set([
  "api",
  "login",
  "setup",
  "dashboard",
  "users",
  "sessions",
  "nodes",
  "traffic",
  "audit",
  "settings",
  "logs",
  "resellers",
  "api-docs",
  "api-keys",
  "sub",
  "dev",
  "_next",
  "favicon.ico",
]);

export const PANEL_ADMIN_ROUTE_ROOTS = new Set([
  "login",
  "setup",
  "dev",
  "dashboard",
  "users",
  "sessions",
  "nodes",
  "traffic",
  "audit",
  "settings",
  "logs",
  "resellers",
  "api-docs",
  "api-keys",
]);

export function isReservedPanelRoot(segment: string): boolean {
  return RESERVED_ROOTS.has(segment.trim().replace(/^\/+|\/+$/g, "").toLowerCase());
}

export function normalizePanelPrefix(raw: string | null | undefined): string {
  if (!raw) return "";
  const normalized = raw.trim().replace(/^\/+|\/+$/g, "").toLowerCase();
  if (!normalized || RESERVED_ROOTS.has(normalized)) return "";
  return normalized;
}

function readPrefixCookie(): string {
  if (typeof document === "undefined") return "";
  const match = document.cookie.match(new RegExp(`(?:^|; )${COOKIE_KEY}=([^;]*)`));
  if (!match?.[1]) return "";
  try {
    return normalizePanelPrefix(decodeURIComponent(match[1]));
  } catch {
    return "";
  }
}

function writePrefixCookie(prefix: string): void {
  if (typeof document === "undefined") return;
  if (!prefix) {
    document.cookie = `${COOKIE_KEY}=; path=/; max-age=0; samesite=lax`;
    return;
  }
  document.cookie = `${COOKIE_KEY}=${encodeURIComponent(prefix)}; path=/; max-age=31536000; samesite=lax`;
}

export function prefixFromPathname(pathname: string): string {
  const segment = pathname.split("/").filter(Boolean)[0]?.toLowerCase() ?? "";
  if (!segment || RESERVED_ROOTS.has(segment)) return "";
  if (isSubscriptionPortalPath(pathname, readCachedSubscriptionPrefix(), "")) return "";
  return segment;
}

export function readCachedPanelPrefix(): string {
  const fromCookie = readPrefixCookie();
  if (fromCookie) return fromCookie;
  if (typeof window === "undefined") return "";
  return normalizePanelPrefix(localStorage.getItem(STORAGE_KEY));
}

export function readBootstrapPanelPrefix(): string {
  if (typeof window === "undefined") return "";
  const boot = (window as Window & { __APADANA_PUBLIC_PREFIX__?: string }).__APADANA_PUBLIC_PREFIX__;
  return normalizePanelPrefix(boot);
}

export function readImmediatePanelPrefix(): string {
  if (typeof window === "undefined") return "";
  return (
    readBootstrapPanelPrefix() ||
    readCachedPanelPrefix() ||
    prefixFromPathname(window.location.pathname)
  );
}

export function writeCachedPanelPrefix(prefix: string): void {
  const normalized = normalizePanelPrefix(prefix);
  if (typeof window !== "undefined") {
    if (normalized) localStorage.setItem(STORAGE_KEY, normalized);
    else localStorage.removeItem(STORAGE_KEY);
  }
  writePrefixCookie(normalized);
}

export function knownAdminLoginPath(): string | null {
  if (typeof window === "undefined") return null;
  const boot = readBootstrapPanelPrefix();
  const stored = boot || readCachedPanelPrefix();
  let path = "";
  if (stored) path = panelPath("/login/", stored);
  else if ((window as Window & { __APADANA_LOGIN_READY__?: number }).__APADANA_LOGIN_READY__) path = "/login/";
  if (!path) return null;
  const port = window.location.port ? `:${window.location.port}` : "";
  return `${window.location.protocol}//${window.location.hostname}${port}${path}`;
}

export async function resolvePanelPrefix(): Promise<string> {
  const cached = readCachedPanelPrefix();
  if (cached) return cached;

  if (typeof window !== "undefined") {
    const fromUrl = prefixFromPathname(window.location.pathname);
    if (fromUrl) {
      writeCachedPanelPrefix(fromUrl);
      return fromUrl;
    }

    try {
      const response = await fetch("/api/v1/settings/panel/public", { cache: "no-store" });
      if (response.ok) {
        const data = (await response.json()) as { path_prefix?: string };
        const next = normalizePanelPrefix(data.path_prefix);
        if (next) {
          writeCachedPanelPrefix(next);
          return next;
        }
      }
    } catch {
    }
  }

  return "";
}

export function panelPath(path: string, prefix?: string): string {
  const p = normalizePanelPrefix(prefix ?? readCachedPanelPrefix());
  const raw = path.startsWith("/") ? path : `/${path}`;
  const qIndex = raw.indexOf("?");
  const pathname = qIndex >= 0 ? raw.slice(0, qIndex) : raw;
  const search = qIndex >= 0 ? raw.slice(qIndex) : "";

  if (!p) return raw;

  const prefixPath = `/${p}`;
  if (pathname === prefixPath || pathname.startsWith(`${prefixPath}/`)) {
    return raw;
  }
  if (pathname === "/") {
    return `${prefixPath}${search}`;
  }
  return `${prefixPath}${pathname}${search}`;
}

export function stripPanelPrefix(pathname: string, prefix: string): string {
  const p = normalizePanelPrefix(prefix);
  if (!p) return pathname;
  const prefixPath = `/${p}`;
  if (pathname === prefixPath) return "/";
  if (pathname.startsWith(`${prefixPath}/`)) {
    return pathname.slice(prefixPath.length) || "/";
  }
  return pathname;
}

export function hasPanelPrefix(pathname: string, prefix: string): boolean {
  const p = normalizePanelPrefix(prefix);
  if (!p) return true;
  const prefixPath = `/${p}`;
  return pathname === prefixPath || pathname.startsWith(`${prefixPath}/`);
}


export function syncPrefixedAddressBar(prefix: string): boolean {
  if (typeof window === "undefined") return false;
  const p = normalizePanelPrefix(prefix);
  if (!p) return false;

  const path = window.location.pathname;
  if (hasPanelPrefix(path, p)) return false;
  if (isSubscriptionPortalPath(path, readCachedSubscriptionPrefix(), p)) return false;

  const rootSeg = path.replace(/^\/+/, "").split("/")[0]?.toLowerCase() || "";
  const isRoot = path === "/" || path === "";
  if (!isRoot && !PANEL_ADMIN_ROUTE_ROOTS.has(rootSeg)) return false;

  let internal = isRoot ? "/" : path;
  if (internal !== "/" && !internal.endsWith("/")) {
    internal = `${internal}/`;
  }
  const target = `${panelPath(internal, p)}${window.location.search}${window.location.hash}`;
  const current = `${path}${window.location.search}${window.location.hash}`;
  if (current === target) return false;

  try {
    window.history.replaceState(window.history.state ?? {}, "", target);
    return true;
  } catch {
    return false;
  }
}
