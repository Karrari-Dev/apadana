"use client";

import Link from "next/link";
import type { ComponentProps } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useNavigationProgress } from "@/components/navigation/navigation-progress";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { usePanelPath, usePanelRouter } from "@/components/providers/panel-prefix-provider";
import { prefetchPanelRoute } from "@/lib/panel-prefetch";
import { resetShellScroll } from "@/lib/shell-scroll";

type PanelNavLinkProps = Omit<ComponentProps<typeof Link>, "href"> & {
  href: string;
};

export function PanelNavLink({ href, onClick, onMouseEnter, onFocus, ...props }: PanelNavLinkProps) {
  const path = usePanelPath();
  const router = usePanelRouter();
  const queryClient = useQueryClient();
  const session = useAdminSession();
  const progress = useNavigationProgress();
  const resolved = path(href);
  const isReseller = session?.role === "reseller";

  const warm = () => {
    void prefetchPanelRoute(queryClient, href, isReseller);
  };

  return (
    <Link
      {...props}
      href={resolved}
      prefetch
      scroll={false}
      onMouseEnter={(event) => {
        warm();
        onMouseEnter?.(event);
      }}
      onFocus={(event) => {
        warm();
        onFocus?.(event);
      }}
      onClick={(event) => {
        onClick?.(event);
        if (event.defaultPrevented) return;
        if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
        event.preventDefault();
        resetShellScroll();
        if (progress) {
          progress.startNavigation(() => router.push(href));
        } else {
          router.push(href);
        }
      }}
    />
  );
}
