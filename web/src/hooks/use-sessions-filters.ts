"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { usePanelPath } from "@/components/providers/panel-prefix-provider";
import {
  parseSessionActiveFilter,
  parseSessionListFilters,
  parseSessionNodeFilter,
  parseSessionProtocolFilter,
  serializeSessionListFilters,
  serializeSessionProtocolFilter,
  type SessionListFilterState,
} from "@/lib/sessions-list-filters";

export type SessionsFilterState = SessionListFilterState;

const DEFAULTS: SessionsFilterState = {
  page: 1,
  username: "",
  protocol: "all",
  node: "all",
  active: "active",
};


export function useSessionsFilters() {
  const publicPath = usePanelPath();
  const [filters, setFilters] = useState<SessionsFilterState>(() =>
    typeof window === "undefined" ? DEFAULTS : parseSessionListFilters(window.location.search),
  );
  const [usernameDraft, setDraft] = useState(filters.username);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const cancel = useCallback(() => {
    if (timer.current != null) clearTimeout(timer.current);
    timer.current = null;
  }, []);

  const syncUrl = useCallback(
    (next: SessionsFilterState) => {
      if (typeof window === "undefined") return;
      const qs = serializeSessionListFilters(next);
      const href = publicPath(qs ? `/sessions?${qs}` : "/sessions");
      window.history.replaceState(window.history.state ?? {}, "", href);
    },
    [publicPath],
  );

  useEffect(() => {
    const onPopState = () => {
      cancel();
      const next = parseSessionListFilters(window.location.search);
      setFilters(next);
      setDraft(next.username);
    };
    window.addEventListener("popstate", onPopState);
    return () => {
      cancel();
      window.removeEventListener("popstate", onPopState);
    };
  }, [cancel]);

  useEffect(() => {
    syncUrl(filters);
  }, [filters, syncUrl]);

  const applyUsername = useCallback((username: string) => {
    setFilters((prev) => prev.username === username ? prev : { ...prev, username, page: 1 });
  }, []);

  const setUsernameDraft = useCallback((value: string) => {
    setDraft(value);
    cancel();
    timer.current = setTimeout(() => {
      timer.current = null;
      applyUsername(value.trim());
    }, 300);
  }, [applyUsername, cancel]);

  const syncUsernameUrl = useCallback(() => {
    cancel();
    const trimmed = usernameDraft.trim();
    if (trimmed !== usernameDraft) setDraft(trimmed);
    applyUsername(trimmed);
  }, [applyUsername, cancel, usernameDraft]);

  const patchFilters = useCallback(
    (patch: Partial<SessionsFilterState>, opts?: { resetPage?: boolean }) => {
      setFilters((prev) => {
        const next = {
          ...prev,
          ...patch,
          ...(opts?.resetPage !== false && !("page" in patch) ? { page: 1 } : {}),
        };
        if (patch.protocol != null) {
          next.protocol = serializeSessionProtocolFilter(parseSessionProtocolFilter(next.protocol));
        }
        if (patch.node != null) {
          next.node = parseSessionNodeFilter(next.node);
        }
        if (patch.active != null) {
          next.active = parseSessionActiveFilter(next.active);
        }
        return next;
      });
    },
    [],
  );

  return {
    page: filters.page,
    protocolFilter: filters.protocol,
    nodeFilter: filters.node,
    activeFilter: filters.active,
    usernameDebounced: filters.username,
    usernameDraft,
    setUsernameDraft,
    patchFilters,
    syncUsernameUrl,
    setPage: (page: number) => patchFilters({ page }, { resetPage: false }),
  };
}
