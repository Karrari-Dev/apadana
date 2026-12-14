
import { NextResponse, type NextRequest } from "next/server";

const API_ORIGIN = process.env.APADANA_API_ORIGIN ?? "http://127.0.0.1:8000";
const UI_MODE = process.env.APADANA_UI_MODE ?? "admin";
const PUBLIC_FILE = /\.(?:ico|png|jpg|jpeg|svg|webp|gif|css|js|woff2?)$/i;

let cachedPanelPrefix = "";
let cachedPanelAt = 0;
let cachedSubscriptionPrefix = "";
let panelRefresh: Promise<void> | null = null;

async function fetchPanelPrefix(): Promise<string> {
  const now = Date.now();
  if (now - cachedPanelAt < 30_000) return cachedPanelPrefix;
  const refresh = () => {
    if (!panelRefresh) {
      panelRefresh = (async () => {
        try {
          const response = await fetch(`${API_ORIGIN}/api/v1/settings/panel/public`, {
            cache: "no-store",
          });
          if (!response.ok) return;
          const data = (await response.json()) as { path_prefix?: string };
          cachedPanelPrefix = (data.path_prefix ?? "").trim().replace(/^\/+|\/+$/g, "").toLowerCase();
          cachedPanelAt = Date.now();
        } catch {
        } finally {
          panelRefresh = null;
        }
      })();
    }
    return panelRefresh;
  };
  if (cachedPanelAt > 0) {
    void refresh();
    return cachedPanelPrefix;
  }
  await refresh();
  return cachedPanelPrefix;
}

async function fetchSubscriptionPrefix(): Promise<string> {
  try {
    const response = await fetch(`${API_ORIGIN}/api/v1/settings/panel/subscription/public`, {
      cache: "no-store",
    });
    if (!response.ok) return cachedSubscriptionPrefix || "sub";
    const data = (await response.json()) as { path_prefix?: string };
    cachedSubscriptionPrefix = (data.path_prefix ?? "sub").trim().replace(/^\/+|\/+$/g, "").toLowerCase();
    return cachedSubscriptionPrefix || "sub";
  } catch {
    return cachedSubscriptionPrefix || "sub";
  }
}

function isStaticAsset(pathname: string): boolean {
  return pathname === "/favicon.ico" || PUBLIC_FILE.test(pathname);
}

const ADMIN_ROUTE_ROOTS = new Set([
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
  "dev",
]);

function isGatewayRequest(request: NextRequest): boolean {
  return Boolean(request.headers.get("x-forwarded-host"));
}

function publicOrigin(request: NextRequest): string {
  const forwardedHost = request.headers.get("x-forwarded-host");
  const host = forwardedHost ?? request.headers.get("host");
  const proto = request.headers.get("x-forwarded-proto") ?? request.nextUrl.protocol.replace(":", "") ?? "http";
  if (host) {
    return `${proto}://${host}`;
  }
  return request.nextUrl.origin;
}

function redirectWithPublicOrigin(request: NextRequest, pathname: string): NextResponse {
  const target = new URL(pathname, publicOrigin(request));
  target.search = request.nextUrl.search;
  return NextResponse.redirect(target);
}

function shouldRedirectToPanelPrefix(pathname: string): boolean {
  if (pathname === "/") return true;
  const root = pathname.split("/").filter(Boolean)[0]?.toLowerCase() ?? "";
  return ADMIN_ROUTE_ROOTS.has(root);
}

function subscriptionRewrite(pathname: string, prefix: string): string | null {
  const root = `/${prefix}`;
  if (pathname === root || pathname === `${root}/`) return null;
  if (!pathname.startsWith(`${root}/`)) return null;
  const tokenPart = pathname.slice(root.length + 1);
  if (!tokenPart || tokenPart.includes("/")) return null;
  return `/sub/${tokenPart}`;
}

async function handleSubscriptionMode(request: NextRequest) {
  const { pathname } = request.nextUrl;
  if (pathname.startsWith("/api/") || pathname.startsWith("/_next/") || isStaticAsset(pathname)) {
    return NextResponse.next();
  }

  if (pathname === "/sub" || pathname.startsWith("/sub/")) {
    return NextResponse.next();
  }

  const prefix = await fetchSubscriptionPrefix();
  const rewritten = subscriptionRewrite(pathname, prefix);
  if (!rewritten) {
    return new NextResponse("Not Found", { status: 404 });
  }

  const url = request.nextUrl.clone();
  url.pathname = rewritten;
  return NextResponse.rewrite(url);
}

async function handleAdminMode(request: NextRequest) {
  const { pathname } = request.nextUrl;
  if (pathname.startsWith("/api/") || pathname.startsWith("/_next/") || isStaticAsset(pathname)) {
    return NextResponse.next();
  }

  const subscriptionPrefix = await fetchSubscriptionPrefix();
  const subscriptionRewritten = subscriptionRewrite(pathname, subscriptionPrefix);
  if (subscriptionRewritten) {
    const url = request.nextUrl.clone();
    url.pathname = subscriptionRewritten;
    return NextResponse.rewrite(url);
  }

  if (pathname === "/sub" || pathname.startsWith("/sub/")) {
    return NextResponse.next();
  }

  const prefix = await fetchPanelPrefix();
  if (!prefix) {
    return NextResponse.next();
  }

  const prefixRoot = `/${prefix}`;
  const hasPrefix = pathname === prefixRoot || pathname.startsWith(`${prefixRoot}/`);

  if (!hasPrefix) {
    if (shouldRedirectToPanelPrefix(pathname)) {
      if (isGatewayRequest(request)) {
        return NextResponse.next();
      }
      const dest = pathname === "/" ? prefixRoot : `${prefixRoot}${pathname}`;
      return redirectWithPublicOrigin(request, dest);
    }
    return new NextResponse("Not Found", { status: 404 });
  }

  const stripped = pathname === prefixRoot ? "/" : pathname.slice(prefixRoot.length);
  const url = request.nextUrl.clone();
  url.pathname = stripped || "/";
  return NextResponse.rewrite(url);
}

export async function middleware(request: NextRequest) {
  if (UI_MODE === "subscription") {
    return handleSubscriptionMode(request);
  }
  return handleAdminMode(request);
}

export const config = {
  matcher: ["/((?!_next/static|_next/image).*)"],
};
