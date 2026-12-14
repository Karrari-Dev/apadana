import { afterEach, describe, expect, it, vi } from "vitest";
import {
  resetSubscriptionTokenBootForTests,
  resolveSubscriptionToken,
  tokenFromPathname,
} from "@/lib/subscription-token";

describe("tokenFromPathname", () => {
  it("reads the last segment of /sub/{token}", () => {
    expect(tokenFromPathname("/sub/abc-token-value")).toBe("abc-token-value");
    expect(tokenFromPathname("/sub/abc-token-value/")).toBe("abc-token-value");
  });

  it("reads a custom reseller prefix", () => {
    expect(tokenFromPathname("/rsub/abc-token-value")).toBe("abc-token-value");
  });

  it("ignores the static-export placeholder", () => {
    expect(tokenFromPathname("/sub/_")).toBe("");
    expect(tokenFromPathname("/sub/_/")).toBe("");
  });
});

describe("resolveSubscriptionToken", () => {
  afterEach(() => {
    resetSubscriptionTokenBootForTests();
    vi.unstubAllGlobals();
  });

  it("prefers a real useParams token", () => {
    expect(resolveSubscriptionToken("live-token", "/sub/_")).toBe("live-token");
    expect(resolveSubscriptionToken(["live-token"], "/sub/_")).toBe("live-token");
  });

  it("falls back to the pathname when params are the export placeholder", () => {
    expect(resolveSubscriptionToken("_", "/rsub/from-path-token")).toBe("from-path-token");
  });

  it("keeps the first URL token after the location is rewritten to /sub/_/", () => {
    vi.stubGlobal("window", { location: { pathname: "/rsub/keep-this-token-xx" } });
    expect(resolveSubscriptionToken("_", "/sub/_")).toBe("keep-this-token-xx");
    vi.stubGlobal("window", { location: { pathname: "/sub/_/" } });
    expect(resolveSubscriptionToken("_", "/sub/_")).toBe("keep-this-token-xx");
  });

  it("picks up a real token after this module loaded on a non-portal path", () => {
    vi.stubGlobal("window", { location: { pathname: "/login" } });
    expect(resolveSubscriptionToken("_", "/sub/_")).toBe("");
    vi.stubGlobal("window", { location: { pathname: "/rsub/later-token-value" } });
    expect(resolveSubscriptionToken("_", "/sub/_")).toBe("later-token-value");
  });
});
