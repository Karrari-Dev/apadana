import { describe, expect, it } from "vitest";

import { safeDownloadBasename } from "./download";

describe("safeDownloadBasename", () => {
  it("keeps a normal username", () => {
    expect(safeDownloadBasename("alice-subscription-qr")).toBe("alice-subscription-qr");
  });

  it("strips path and reserved characters", () => {
    expect(safeDownloadBasename('a/b\\c:d*e?.png')).toBe("a-b-c-d-e");
  });

  it("falls back when empty", () => {
    expect(safeDownloadBasename("***", "qr")).toBe("qr");
  });
});
