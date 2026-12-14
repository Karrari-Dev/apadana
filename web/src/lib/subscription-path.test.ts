import { describe, expect, it } from "vitest";
import {
  isCustomerSubscriptionPath,
  isSubscriptionLocaleSurface,
  isSubscriptionPortalPath,
} from "@/lib/subscription-path";

describe("isCustomerSubscriptionPath", () => {
  it("treats the built-in /sub route as the customer page", () => {
    expect(isCustomerSubscriptionPath("/sub")).toBe(true);
    expect(isCustomerSubscriptionPath("/sub/abcdefghijklmnopqrstuvwxyz")).toBe(true);
  });

  it("treats a custom subscription prefix + token as the customer page", () => {
    expect(isCustomerSubscriptionPath("/shop/abcdefghijklmnopqrstuvwxyz")).toBe(true);
  });

  it("does not treat admin routes as the customer page", () => {
    expect(isCustomerSubscriptionPath("/settings")).toBe(false);
    expect(isCustomerSubscriptionPath("/users")).toBe(false);
    expect(isCustomerSubscriptionPath("/kako/users")).toBe(false);
    expect(isSubscriptionPortalPath("/kako/users", "sub", "kako")).toBe(false);
  });
});

describe("isSubscriptionLocaleSurface", () => {
  it("treats a first-visit custom prefix token as the customer page", () => {
    expect(isSubscriptionLocaleSurface("/shop/abcdefghijklmnopqrstuvwxyz", "sub")).toBe(true);
  });

  it("uses the cached custom prefix even without a token yet", () => {
    expect(isSubscriptionLocaleSurface("/shop", "shop")).toBe(true);
  });

  it("does not treat admin routes as the customer locale surface", () => {
    expect(isSubscriptionLocaleSurface("/settings", "sub")).toBe(false);
    expect(isSubscriptionLocaleSurface("/kako/users", "sub")).toBe(false);
    expect(isSubscriptionLocaleSurface("/users/abcdefghijklmnopqrstuvwxyz", "sub")).toBe(false);
  });

  it("treats dedicated subscription UI mode as the customer surface", () => {
    expect(isSubscriptionLocaleSurface("/anything", "sub", "subscription")).toBe(true);
  });
});
