import { describe, expect, it } from "vitest";
import { resolveUserId, userIdFromPathname } from "@/lib/user-id-from-path";

describe("userIdFromPathname", () => {
  it("reads the id after /users/", () => {
    expect(userIdFromPathname("/users/42")).toBe(42);
    expect(userIdFromPathname("/panel/users/7")).toBe(7);
  });

  it("ignores the static-export placeholder", () => {
    expect(userIdFromPathname("/users/_")).toBe(0);
    expect(userIdFromPathname("/users/[id]")).toBe(0);
    expect(userIdFromPathname("/users")).toBe(0);
  });
});

describe("resolveUserId", () => {
  it("prefers a real route param", () => {
    expect(resolveUserId("12", "/users/_")).toBe(12);
  });

  it("falls back to the path when the param is the placeholder", () => {
    expect(resolveUserId("_", "/users/19")).toBe(19);
  });
});
