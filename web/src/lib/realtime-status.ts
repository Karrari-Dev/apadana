import type { RealtimeStatus } from "@/lib/realtime-config";

export type RealtimeView = "live" | "connecting" | "polling" | "offline";

export function normalizeRealtimeStatus(status: RealtimeStatus): RealtimeView {
  if (typeof navigator !== "undefined" && navigator.onLine === false) return "offline";
  if (status === "disconnected") return "offline";
  if (status === "polling") return "polling";
  if (status === "connecting") return "connecting";
  return "live";
}

export function mergeRealtimeStatus(...statuses: RealtimeStatus[]): RealtimeStatus {
  if (typeof navigator !== "undefined" && navigator.onLine === false) return "disconnected";
  if (statuses.some((s) => s === "connected")) return "connected";
  if (statuses.some((s) => s === "connecting")) return "connecting";
  if (statuses.some((s) => s === "polling")) return "polling";
  return "disconnected";
}

export function isRealtimeLive(status: RealtimeStatus): boolean {
  return normalizeRealtimeStatus(status) === "live";
}
