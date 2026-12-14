"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { useSearchParams } from "next/navigation";
import { goUsersAddress, goUsersFilters, type GoUsersFilters } from "@/lib/go-users-filters";

export function useGoUsersFilters(isAdmin: boolean) {
  const searchParams = useSearchParams();
  const filters = goUsersFilters(searchParams, isAdmin);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const [draft, setDraft] = useState<{ source: string; value: string } | null>(null);
  const cancel = useCallback(() => {
    if (timer.current != null) clearTimeout(timer.current);
    timer.current = null;
  }, []);
  useEffect(() => cancel, [cancel, filters.username]);

  const patch = useCallback((updates: Partial<GoUsersFilters>) => {
    const { pathname, search, hash } = window.location;
    const current = goUsersFilters(new URLSearchParams(search), isAdmin);
    const next = goUsersAddress(pathname, { ...current, page: 1, ...updates }) + hash;
    if (next !== pathname + search + hash) window.history.replaceState(null, "", next);
  }, [isAdmin]);

  const setSearch = (raw: string) => {
    const username = raw.trim();
    const source = filters.username;
    setDraft({ source, value: raw });
    cancel();
    if (username === source) return;
    timer.current = setTimeout(() => {
      timer.current = null;
      const current = goUsersFilters(new URLSearchParams(window.location.search), isAdmin);
      if (current.username === source) patch({ username });
    }, 300);
  };

  return { filters, patch, search: draft?.source === filters.username ? draft.value : filters.username, setSearch };
}
