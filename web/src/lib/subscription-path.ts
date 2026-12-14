const STORAGE_KEY = "apadana_subscription_prefix";
const DEFAULT_PREFIX = "sub";

export const ADMIN_ROUTE_ROOTS = new Set([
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
  "api",
  "dev",
  "_next",
]);

export function normalizeSubscriptionPrefix(raw: string | null | undefined): string {
  const trimmed = (raw ?? DEFAULT_PREFIX).trim().replace(/^\/+|\/+$/g, "").toLowerCase();
  return trimmed || DEFAULT_PREFIX;
}

export function readCachedSubscriptionPrefix(): string {
  if (typeof window === "undefined") return DEFAULT_PREFIX;
  return normalizeSubscriptionPrefix(localStorage.getItem(STORAGE_KEY));
}

export function writeCachedSubscriptionPrefix(prefix: string): void {
  if (typeof window === "undefined") return;
  localStorage.setItem(STORAGE_KEY, normalizeSubscriptionPrefix(prefix));
}

export function syncSubscriptionSettingsCache(settings: {
  subscription_path_prefix?: string | null;
  subscription_ui_port?: number | null;
}): void {
  if (settings.subscription_path_prefix) {
    writeCachedSubscriptionPrefix(settings.subscription_path_prefix);
  }
}

function looksLikeOpaqueToken(token: string): boolean {
  return token.length >= 16 && /^[A-Za-z0-9_-]+$/.test(token);
}


export function looksLikeSubscriptionTokenPath(pathname: string): boolean {
  const normalized = (pathname.split("?")[0] ?? pathname).replace(/\/+$/, "") || "/";

  if (normalized === "/sub") return false;
  if (normalized.startsWith("/sub/")) {
    const token = normalized.slice("/sub/".length);
    return Boolean(token) && !token.includes("/") && looksLikeOpaqueToken(token);
  }

  const parts = normalized.split("/").filter(Boolean);
  if (parts.length !== 2) return false;

  const prefix = parts[0]?.toLowerCase() ?? "";
  const token = parts[1] ?? "";
  if (!prefix || !token) return false;
  if (ADMIN_ROUTE_ROOTS.has(prefix) || ADMIN_ROUTE_ROOTS.has(token.toLowerCase())) return false;
  if (!/^[a-z][a-z0-9_-]{2,31}$/.test(prefix)) return false;
  return looksLikeOpaqueToken(token);
}

export function isSubscriptionPortalPath(
  pathname: string,
  subscriptionPrefix?: string,
  panelPrefix?: string,
): boolean {
  const normalized = (pathname.split("?")[0] ?? pathname).replace(/\/+$/, "") || "/";

  const panel = (panelPrefix ?? "").trim().replace(/^\/+|\/+$/g, "").toLowerCase();
  if (panel) {
    const root = `/${panel}`;
    if (normalized === root || normalized.startsWith(`${root}/`)) return false;
  }

  if (looksLikeSubscriptionTokenPath(normalized)) return true;

  const prefix = normalizeSubscriptionPrefix(subscriptionPrefix ?? readCachedSubscriptionPrefix());
  const root = `/${prefix}`;
  if (normalized === root) return false;
  if (!normalized.startsWith(`${root}/`)) return false;

  const tokenPart = normalized.slice(root.length + 1);
  return Boolean(tokenPart) && !tokenPart.includes("/") && looksLikeOpaqueToken(tokenPart);
}

export function isCustomerSubscriptionPath(pathname: string | null | undefined): boolean {
  if (!pathname) return false;
  const normalized = (pathname.split("?")[0] ?? pathname).replace(/\/+$/, "") || "/";
  if (normalized === "/sub" || normalized.startsWith("/sub/")) return true;
  return isSubscriptionPortalPath(normalized);
}


export function isSubscriptionLocaleSurface(
  pathname: string | null | undefined,
  cachedPrefix?: string | null,
  uiMode?: string | null,
): boolean {
  if (uiMode === "subscription") return true;
  if (!pathname) return false;
  const normalized = (pathname.split("?")[0] ?? pathname).replace(/\/+$/, "") || "/";
  if (normalized === "/sub" || normalized.startsWith("/sub/")) return true;
  if (looksLikeSubscriptionTokenPath(normalized)) return true;
  const prefix = normalizeSubscriptionPrefix(cachedPrefix);
  if (ADMIN_ROUTE_ROOTS.has(prefix)) return false;
  const root = `/${prefix}`;
  return normalized === root || normalized.startsWith(`${root}/`);
}

export async function resolveSubscriptionPrefix(): Promise<string> {
  if (typeof window === "undefined") return DEFAULT_PREFIX;

  try {
    const response = await fetch("/api/v1/settings/panel/subscription/public", { cache: "no-store" });
    if (!response.ok) return readCachedSubscriptionPrefix();
    const data = (await response.json()) as { path_prefix?: string };
    const next = normalizeSubscriptionPrefix(data.path_prefix);
    writeCachedSubscriptionPrefix(next);
    return next;
  } catch {
    return readCachedSubscriptionPrefix();
  }
}
