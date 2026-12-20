"use client";

import { useCallback, useEffect, useState, type CSSProperties, type FocusEvent } from "react";

const MOBILE_BREAKPOINT_PX = 640;
const KEYBOARD_SHRINK_THRESHOLD_PX = 100;
const EDGE_MARGIN_PX = 8;

function computeMobileDialogStyle(): CSSProperties | undefined {
  if (typeof window === "undefined") return undefined;
  const vv = window.visualViewport;
  const innerW = window.innerWidth || 0;
  const innerH = window.innerHeight || 0;
  const vvH = vv && vv.height > 0 ? vv.height : innerH;
  const vvTop = vv && Number.isFinite(vv.offsetTop) ? Math.max(0, vv.offsetTop) : 0;
  const isMobileWidth = innerW > 0 && innerW < MOBILE_BREAKPOINT_PX;
  const isKeyboardOpen = innerH > 0 && vvH < innerH - KEYBOARD_SHRINK_THRESHOLD_PX;
  if (!isMobileWidth && !isKeyboardOpen) return undefined;
  const maxHeight = Math.max(180, Math.floor(vvH - EDGE_MARGIN_PX * 2));
  return {
    top: `${Math.round(vvTop + EDGE_MARGIN_PX)}px`,
    maxHeight: `${maxHeight}px`,
    translate: "-50% 0",
  };
}

export function useMobileDialogViewport() {
  const [viewportStyle, setViewportStyle] = useState<CSSProperties | undefined>(() =>
    computeMobileDialogStyle(),
  );

  useEffect(() => {
    if (typeof window === "undefined") return;
    const sync = () => setViewportStyle(computeMobileDialogStyle());
    sync();
    window.addEventListener("resize", sync);
    window.visualViewport?.addEventListener("resize", sync);
    window.visualViewport?.addEventListener("scroll", sync);
    return () => {
      window.removeEventListener("resize", sync);
      window.visualViewport?.removeEventListener("resize", sync);
      window.visualViewport?.removeEventListener("scroll", sync);
    };
  }, []);

  const handleFocusCapture = useCallback((event: FocusEvent<HTMLElement>) => {
    const target = event.target;
    if (
      !(target instanceof HTMLElement) ||
      !target.matches("input, textarea, select")
    ) {
      return;
    }
    if (typeof window === "undefined") return;
    const vv = window.visualViewport;
    const isNarrowOrKeyboard =
      window.innerWidth < MOBILE_BREAKPOINT_PX ||
      (vv != null && vv.height < window.innerHeight - KEYBOARD_SHRINK_THRESHOLD_PX);
    if (!isNarrowOrKeyboard) return;
    const scrollTarget = () => {
      if (!target.isConnected) return;
      try {
        target.scrollIntoView({ block: "nearest", behavior: "smooth" });
      } catch {
      }
    };
    requestAnimationFrame(scrollTarget);
    window.setTimeout(scrollTarget, 180);
  }, []);

  return { viewportStyle, handleFocusCapture };
}
