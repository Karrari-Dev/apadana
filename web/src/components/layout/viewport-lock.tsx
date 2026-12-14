"use client";

import { useLayoutEffect } from "react";
import { usePathname } from "next/navigation";
import { resetDesktopBaselineScale, syncAppViewport } from "@/lib/app-viewport";

export function ViewportLock() {
  const pathname = usePathname();

  useLayoutEffect(() => {
    resetDesktopBaselineScale();
  }, []);

  useLayoutEffect(() => {
    let wasUnfixed = false;
    let relockFrame = 0;
    const apply = () =>
      syncAppViewport(
        document.documentElement,
        window.visualViewport,
        window,
        window.screen,
      );
    const run = () => {
      const box = apply();
      if (!box.desktopSite) resetDesktopBaselineScale();
      if (wasUnfixed && !box.pageZoom) {
        cancelAnimationFrame(relockFrame);
        relockFrame = requestAnimationFrame(() => {
          relockFrame = requestAnimationFrame(() => {
            apply();
          });
        });
      }
      wasUnfixed = box.pageZoom;
    };
    run();
    try {
      window.history.scrollRestoration = "manual";
    } catch {
    }
    window.addEventListener("resize", run);
    window.addEventListener("orientationchange", run);
    window.addEventListener("pageshow", run);
    window.visualViewport?.addEventListener("resize", run);
    window.visualViewport?.addEventListener("scroll", run);
    return () => {
      cancelAnimationFrame(relockFrame);
      window.removeEventListener("resize", run);
      window.removeEventListener("orientationchange", run);
      window.removeEventListener("pageshow", run);
      window.visualViewport?.removeEventListener("resize", run);
      window.visualViewport?.removeEventListener("scroll", run);
    };
  }, [pathname]);
  return null;
}
