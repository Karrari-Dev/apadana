"use client";

import { useLayoutEffect } from "react";
import { useInternalPathname } from "@/components/providers/panel-prefix-provider";
import { resetShellScroll } from "@/lib/shell-scroll";


export function ShellScrollReset() {
  const pathname = useInternalPathname();
  useLayoutEffect(() => {
    resetShellScroll();
  }, [pathname]);
  return null;
}
