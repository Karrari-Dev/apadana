import type { AdminSession, TrafficPeriodPoint } from "@/types/api";
import { protocolLabel } from "@/lib/protocol-labels";

export interface RankedItem {
  id: string;
  label: string;
  value: number;
  sublabel?: string;
}

export function sessionBytes(s: AdminSession): number {
  return (s.bytes_up ?? 0) + (s.bytes_down ?? 0);
}

export function sessionDurationSeconds(s: AdminSession): number | null {
  const started = Date.parse(s.connected_at);
  if (Number.isNaN(started)) return null;
  const end = s.active ? Date.now() : Date.parse(s.last_seen ?? s.connected_at);
  if (Number.isNaN(end)) return null;
  return Math.max(0, Math.round((end - started) / 1000));
}

export function topUsersFromSessions(sessions: AdminSession[], limit = 5): RankedItem[] {
  const map = new Map<string, RankedItem>();
  for (const s of sessions) {
    const key = String(s.user_id);
    const cur = map.get(key) ?? { id: key, label: s.username, value: 0 };
    cur.value += sessionBytes(s);
    map.set(key, cur);
  }
  return [...map.values()].sort((a, b) => b.value - a.value).slice(0, limit);
}

export function topNodesFromSessions(sessions: AdminSession[], limit = 5): RankedItem[] {
  const map = new Map<string, RankedItem>();
  for (const s of sessions) {
    if (s.is_panel_host) continue;
    const key = String(s.node_id);
    const cur = map.get(key) ?? { id: key, label: s.node_name, value: 0, sublabel: `${s.protocol}` };
    cur.value += sessionBytes(s);
    map.set(key, cur);
  }
  return [...map.values()].sort((a, b) => b.value - a.value).slice(0, limit);
}

export function protocolDistribution(sessions: AdminSession[]): RankedItem[] {
  const map = new Map<string, number>();
  for (const s of sessions) {
    map.set(s.protocol, (map.get(s.protocol) ?? 0) + sessionBytes(s));
  }
  return [...map.entries()]
    .map(([protocol, value]) => ({ id: protocol, label: protocolLabel(protocol), value }))
    .sort((a, b) => b.value - a.value);
}

export function mergeTrafficPeriods(series: TrafficPeriodPoint[][]): TrafficPeriodPoint[] {
  const map = new Map<string, TrafficPeriodPoint>();
  for (const points of series) {
    for (const p of points) {
      const key = p.period_start;
      const cur = map.get(key) ?? {
        period_start: key,
        bytes_up: 0,
        bytes_down: 0,
        bytes_total: 0,
      };
      cur.bytes_up += p.bytes_up;
      cur.bytes_down += p.bytes_down;
      cur.bytes_total += p.bytes_total;
      map.set(key, cur);
    }
  }
  return [...map.values()].sort((a, b) => a.period_start.localeCompare(b.period_start));
}

export function onlineUserIdsFromSessions(sessions: AdminSession[]): Set<number> {
  return new Set(sessions.filter((s) => s.active).map((s) => s.user_id));
}
