"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { usePathname, useSearchParams } from "next/navigation";
import { usePanelPrefix, usePanelRouter } from "@/components/providers/panel-prefix-provider";
import { useDebouncedValue } from "@/hooks/use-debounced-value";
import { stripPanelPrefix } from "@/lib/panel-path";


export function useDebouncedUrlParam(
  key: string,
  debounceMs = 300,
  extraOnChange?: (params: URLSearchParams) => void,
) {
  const router = usePanelRouter();
  const pathname = usePathname();
  const { prefix } = usePanelPrefix();
  const internalPath = stripPanelPrefix(pathname, prefix);
  const searchParams = useSearchParams();
  const urlValue = searchParams.get(key) || "";
  const [draft, setDraft] = useState(urlValue);
  const debounced = useDebouncedValue(draft, debounceMs);
  const skipUrlSync = useRef(false);

  useEffect(() => {
    if (skipUrlSync.current) {
      skipUrlSync.current = false;
      return;
    }
    setDraft(urlValue);
  }, [urlValue]);

  const writeUrl = useCallback(
    (raw: string) => {
      const next = raw.trim();
      const current = urlValue.trim();
      if (next === current) return;

      skipUrlSync.current = true;
      const params = new URLSearchParams(searchParams.toString());
      if (next) params.set(key, next);
      else params.delete(key);
      if (key === "username") params.delete("search");
      params.set("page", "1");
      extraOnChange?.(params);
      const qs = params.toString();
      router.replace(qs ? `${internalPath}?${qs}` : internalPath);
    },
    [extraOnChange, internalPath, key, router, searchParams, urlValue],
  );

  useEffect(() => {
    writeUrl(debounced);
  }, [debounced, writeUrl]);

  const setValue = useCallback((value: string) => setDraft(value), []);
  const flush = useCallback(() => {
    const trimmed = draft.trim();
    if (trimmed !== draft) setDraft(trimmed);
    writeUrl(trimmed);
  }, [draft, writeUrl]);

  return { value: draft, debouncedValue: debounced, setValue, flush, urlValue };
}
