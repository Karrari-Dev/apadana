import { describe, expect, it } from "vitest";
import { credentialPasswordRejected } from "./credential-password";

describe("credential passwords", () => {
  it("accepts a spaced password and a long password", () => {
    expect(credentialPasswordRejected("openvpn", "My Pass 123")).toBe(false);
    expect(credentialPasswordRejected("anyconnect", "a".repeat(100))).toBe(false);
    expect(credentialPasswordRejected("l2tp", "")).toBe(false);
  });

  it("rejects a short password, a newline, and an l2tp tab", () => {
    expect(credentialPasswordRejected("openvpn", "abc")).toBe(true);
    expect(credentialPasswordRejected("openvpn", "12\n34")).toBe(true);
    expect(credentialPasswordRejected("openvpn", "a".repeat(257))).toBe(true);
    expect(credentialPasswordRejected("l2tp", "12\t34")).toBe(true);
    expect(credentialPasswordRejected("anyconnect", "My Pass 123")).toBe(false);
  });
});