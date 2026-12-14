import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";

describe("Card overflow clip", () => {
  it("clips contents on an inner radius box so the card shadow stays rounded", () => {
    const src = fs.readFileSync(
      path.resolve(__dirname, "../components/ui/card.tsx"),
      "utf8",
    );
    expect(src).toContain("splitOverflowHidden");
    expect(src).toContain("overflow-hidden rounded-[inherit]");
    expect(src).not.toMatch(/cn\("enterprise-card[^"]*overflow-hidden/);
  });
});
