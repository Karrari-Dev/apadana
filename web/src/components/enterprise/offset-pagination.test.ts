import { describe, expect, it } from "vitest";
import { clampPage, pageItems } from "./offset-pagination";

describe("clampPage", () => {
  it("returns to the previous page after the last user of the last page is deleted", () => {
    const pageSize = 50;
    expect(clampPage(3, 101, pageSize)).toBe(3);
    expect(clampPage(3, 100, pageSize)).toBe(2);
  });

  it("returns to the last valid page after a bulk delete", () => {
    expect(clampPage(5, 120, 50)).toBe(3);
    expect(clampPage(4, 0, 50)).toBe(1);
    expect(clampPage(0, 10, 50)).toBe(1);
  });
});

describe("pageItems", () => {
  it("keeps a compact numbered list for many pages", () => {
    expect(pageItems(5, 23)).toEqual([1, "ellipsis", 4, 5, 6, "ellipsis", 23]);
    expect(pageItems(1, 3)).toEqual([1, 2, 3]);
  });
});
