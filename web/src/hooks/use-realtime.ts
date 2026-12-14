"use client";

import { useEffect, useRef, useState } from "react";
import { REALTIME_POLL_MS, type RealtimeStatus } from "@/lib/realtime-config";
import { isRealtimeLive } from "@/lib/realtime-status";
import { subscribeRealtime } from "@/lib/realtime-manager";

export type { RealtimeStatus };


export function useRealtime(
  topic: string,
  onTick: (reason?: string) => void,
  pollIntervalMs = REALTIME_POLL_MS,
  enabled = true,
) {
  const [status, setStatus] = useState<RealtimeStatus>("disconnected");
  const onTickRef = useRef(onTick);
  onTickRef.current = onTick;

  useEffect(() => {
    if (!enabled || typeof window === "undefined") return;

    return subscribeRealtime(
      topic,
      (reason) => onTickRef.current(reason),
      setStatus,
      pollIntervalMs,
    );
  }, [topic, pollIntervalMs, enabled]);

  return { status, isLive: isRealtimeLive(status) };
}
