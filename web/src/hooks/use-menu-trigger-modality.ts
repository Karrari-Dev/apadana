"use client";

import { useCallback, useEffect, useState } from "react";

export function useMenuTriggerModality() {
  const [pointerFocus, setPointerFocus] = useState(false);
  const markPointerFocus = useCallback(() => setPointerFocus(true), []);

  useEffect(() => {
    const onKeyDown = () => setPointerFocus(false);
    document.addEventListener("keydown", onKeyDown, true);
    return () => document.removeEventListener("keydown", onKeyDown, true);
  }, []);

  return { pointerFocus, markPointerFocus };
}
