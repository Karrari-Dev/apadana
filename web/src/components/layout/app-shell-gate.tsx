"use client";

import { useEffect, useState } from "react";
import { usePathname } from "next/navigation";
import { AppShell } from "@/components/layout/app-shell";
import { useInternalPathname, usePanelPrefix } from "@/components/providers/panel-prefix-provider";
import {
  isSubscriptionPortalPath,
  readCachedSubscriptionPrefix,
  resolveSubscriptionPrefix,
} from "@/lib/subscription-path";
import { isSubscriptionUiMode } from "@/lib/ui-mode";
import { GO_BACKEND, isGoProductRoute } from "@/lib/go-capabilities";
import { GoUnavailable } from "@/components/layout/go-unavailable";

const ADMIN_PUBLIC_PREFIXES = ["/login", "/setup"] as const;

function isAdminPublicRoute(internalPath: string): boolean {
  if (process.env.NODE_ENV === "development" && (internalPath === "/dev" || internalPath.startsWith("/dev/"))) return true;
  return ADMIN_PUBLIC_PREFIXES.some(
    (prefix) => internalPath === prefix || internalPath.startsWith(`${prefix}/`),
  );
}

export function AppShellGate({ children }: { children: React.ReactNode }) {
  const pathname = usePathname() ?? "/";
  const internalPath = useInternalPathname();
  const { prefix: panelPrefix } = usePanelPrefix();
  const [subscriptionPrefix, setSubscriptionPrefix] = useState(readCachedSubscriptionPrefix);

  useEffect(() => {
    if (GO_BACKEND) return;
    void resolveSubscriptionPrefix().then(setSubscriptionPrefix);
  }, []);

  if (isSubscriptionUiMode()) {
    return <>{children}</>;
  }

  const isPublic =
    isAdminPublicRoute(internalPath) ||
    internalPath === "/sub" ||
    internalPath.startsWith("/sub/") ||
    isSubscriptionPortalPath(pathname, subscriptionPrefix, panelPrefix);

  if (isPublic) return <>{children}</>;
  return <AppShell>{GO_BACKEND && !isGoProductRoute(internalPath) ? <GoUnavailable /> : children}</AppShell>;
}
