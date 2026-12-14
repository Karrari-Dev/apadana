"use client";

import { QueryClient, QueryClientProvider, onlineManager } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { ApiError } from "@/lib/api/client";
import { QUERY_STALE_MS } from "@/lib/realtime-config";

function bindOnlineManager() {
  if (typeof window === "undefined") return;
  onlineManager.setEventListener((setOnline) => {
    const sync = () => setOnline(navigator.onLine);
    window.addEventListener("online", sync);
    window.addEventListener("offline", sync);
    sync();
    return () => {
      window.removeEventListener("online", sync);
      window.removeEventListener("offline", sync);
    };
  });
}

function NetworkRecovery({ client }: { client: QueryClient }) {
  useEffect(() => {
    bindOnlineManager();

    const onOnline = () => {
      void client.resumePausedMutations();
      void client.refetchQueries({ type: "active", stale: true });
    };

    window.addEventListener("online", onOnline);
    return () => window.removeEventListener("online", onOnline);
  }, [client]);

  return null;
}

export function QueryProvider({ children }: { children: React.ReactNode }) {
  const [client] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            staleTime: QUERY_STALE_MS,
            gcTime: 10 * 60_000,
            refetchOnWindowFocus: false,
            refetchOnReconnect: true,
            refetchOnMount: false,
            retry: (failureCount, error) => {
              if (error instanceof ApiError) {
                if (error.status === 0 || error.status >= 500) return failureCount < 1;
                return false;
              }
              return failureCount < 1;
            },
            retryDelay: (attempt) => Math.min(1000 * 2 ** attempt, 8000),
          },
        },
      }),
  );

  return (
    <QueryClientProvider client={client}>
      <NetworkRecovery client={client} />
      {children}
    </QueryClientProvider>
  );
}
