import type { ConnectionLimitMode } from "@/types/api";

export const MAX_WIREGUARD_CONFIGS = 10;

export function wireGuardConfigCount(maxConnections: number | null | undefined, mode?: ConnectionLimitMode | null): number {
  if (mode === "unlimited" || maxConnections == null || !Number.isInteger(maxConnections) || maxConnections < 1) return 1;
  return Math.min(maxConnections, MAX_WIREGUARD_CONFIGS);
}
