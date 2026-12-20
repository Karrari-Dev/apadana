import { describe, expect, it } from "vitest";
import { renderOpenVPNFilename, renderWireGuardFilename } from "./config-filename";

describe("config-filename preview", () => {
  it("renders OpenVPN defaults and templates matching backend rules", () => {
    expect(renderOpenVPNFilename("", "ali", "Germany")).toBe("ali.ovpn");
    expect(renderOpenVPNFilename("Apadana-{node}-{username}", "ali", "Germany")).toBe("Apadana-Germany-ali.ovpn");
    expect(renderOpenVPNFilename("Apadana-{node}-{username}", "ali", "")).toBe("Apadana-ali.ovpn");
    expect(renderOpenVPNFilename("Apadana-{username}.ovpn", "ali", "Main")).toBe("Apadana-ali.ovpn");
    expect(renderOpenVPNFilename("../bad:name*?<>|", "ali", "Main")).toBe("bad-name.ovpn");
  });

  it("renders WireGuard defaults, strict ASCII sanitization, and multi-peer suffixes", () => {
    expect(renderWireGuardFilename("", "ali", "Germany", 1, 1)).toBe("ali.conf");
    expect(renderWireGuardFilename("", "ali", "Germany", 1, 3)).toBe("ali.conf");
    expect(renderWireGuardFilename("", "ali", "Germany", 2, 3)).toBe("ali-2.conf");
    expect(renderWireGuardFilename("Apadana-{username}", "ali", "Germany", 1, 1)).toBe("Apadana-ali.conf");
    expect(renderWireGuardFilename("Apadana-{username}.conf", "ali", "Germany", 2, 3)).toBe("Apadana-ali-2.conf");
    expect(renderWireGuardFilename("سرور {username}", "ali", "Germany", 1, 1)).toBe("ali.conf");
    expect(renderWireGuardFilename("a".repeat(50), "ali", "Main", 1, 1)).toBe(`${"a".repeat(28)}.conf`);
  });
});
