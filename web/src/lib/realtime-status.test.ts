import { describe, expect, it } from "vitest";

import { isRealtimeLive, mergeRealtimeStatus, normalizeRealtimeStatus } from "./realtime-status";

describe("normalizeRealtimeStatus", () => {
  it("keeps connecting distinct from polling", () => {
    expect(normalizeRealtimeStatus("connecting")).toBe("connecting");
    expect(normalizeRealtimeStatus("polling")).toBe("polling");
    expect(normalizeRealtimeStatus("connected")).toBe("live");
    expect(normalizeRealtimeStatus("disconnected")).toBe("offline");
  });
});

describe("isRealtimeLive", () => {
  it("is true only after the socket is open", () => {
    expect(isRealtimeLive("connected")).toBe(true);
    expect(isRealtimeLive("connecting")).toBe(false);
    expect(isRealtimeLive("polling")).toBe(false);
  });
});

describe("mergeRealtimeStatus", () => {
  it("prefers a live socket over connecting or polling", () => {
    expect(mergeRealtimeStatus("polling", "connected", "connecting")).toBe("connected");
    expect(mergeRealtimeStatus("polling", "connecting")).toBe("connecting");
  });
});
