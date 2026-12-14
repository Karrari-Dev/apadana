import type { ConnectionLimitMode } from "@/types/api";

export function parseOnlineCounts(
  raw: Record<string, number> | null | undefined,
): Map<number, number> {
  const map = new Map<number, number>();
  for (const [key, value] of Object.entries(raw ?? {})) {
    const id = Number(key);
    const count = Number(value);
    if (!Number.isInteger(id) || id <= 0 || !Number.isFinite(count) || count <= 0) {
      continue;
    }
    map.set(id, Math.floor(count));
  }
  return map;
}

export function connectionCapUnlimited(
  maxConnections: number | null | undefined,
  mode?: ConnectionLimitMode | null,
): boolean {
  if (mode === "unlimited") return true;
  return maxConnections == null || maxConnections <= 0;
}

export function formatUserConnections(
  live: number | null | undefined,
  maxConnections: number | null | undefined,
  mode?: ConnectionLimitMode | null,
): string {
  const liveSafe = live != null && Number.isFinite(live) ? Math.max(0, Math.floor(live)) : "—";
  if (connectionCapUnlimited(maxConnections, mode)) {
    return `${liveSafe}/∞`;
  }
  return `${liveSafe}/${maxConnections}`;
}
