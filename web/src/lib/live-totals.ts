export interface LiveTotals {
  users: number;
  sessions: number;
}

export function liveTotals(counts: Record<string, number> | undefined | null): LiveTotals {
  let users = 0;
  let sessions = 0;
  for (const value of Object.values(counts ?? {})) {
    if (!Number.isFinite(value) || value < 1) continue;
    users += 1;
    sessions += Math.floor(value);
  }
  return { users, sessions };
}
