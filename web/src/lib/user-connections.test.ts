import { describe, expect, it } from "vitest";

import { formatUserConnections, parseOnlineCounts } from "./user-connections";

describe("formatUserConnections", () => {
  it("shows live over cap", () => {
    expect(formatUserConnections(0, 2)).toBe("0/2");
    expect(formatUserConnections(1, 2)).toBe("1/2");
    expect(formatUserConnections(2, 1)).toBe("2/1");
  });

  it("distinguishes an unavailable live count from a confirmed zero", () => {
    expect(formatUserConnections(null, 2)).toBe("—/2");
    expect(formatUserConnections(undefined, null)).toBe("—/∞");
    expect(formatUserConnections(0, 2)).toBe("0/2");
  });

  it("uses infinity when the account has no cap", () => {
    expect(formatUserConnections(0, null)).toBe("0/∞");
    expect(formatUserConnections(3, 0)).toBe("3/∞");
    expect(formatUserConnections(1, 4, "unlimited")).toBe("1/∞");
  });
});

describe("parseOnlineCounts", () => {
  it("keeps positive integer user ids", () => {
    const map = parseOnlineCounts({ "7": 2, "8": 0, nope: 1, "1.5": 3 });
    expect([...map.entries()]).toEqual([[7, 2]]);
  });
});
