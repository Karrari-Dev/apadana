import { describe, expect, it } from "vitest";
import { liveTotals } from "./live-totals";

describe("liveTotals", () => {
  it("counts users and sessions from the same live rows", () => {
    const totals = liveTotals({ "1": 2, "7": 1, "9": 3 });
    expect(totals).toEqual({ users: 3, sessions: 6 });
    expect(totals.users).toBeLessThanOrEqual(totals.sessions);
  });

  it("ignores empty or invalid counts", () => {
    expect(liveTotals(undefined)).toEqual({ users: 0, sessions: 0 });
    expect(liveTotals({ "1": 0, "2": -1, "3": Number.NaN, "4": 1 })).toEqual({ users: 1, sessions: 1 });
  });
});
