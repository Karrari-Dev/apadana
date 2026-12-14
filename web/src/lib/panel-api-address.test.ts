import { describe, expect, it } from "vitest";
import { panelApiDefaults, resolvePanelApiAddress } from "./panel-api-address";

describe("resolvePanelApiAddress", () => {
  it.each([
    ["http", "198.51.100.10", "", "http://198.51.100.10:8000"],
    ["https", "http://panel.example.com:8443/admin/login", "", "https://panel.example.com:8000"],
    ["http", "https://panel.example.com:443/admin", "", "http://panel.example.com:8000"],
    ["http", "", "198.51.100.10:4443/admin", "http://198.51.100.10:8000"],
    ["http", "http://[2001:db8::1]:8443/ui", "", "http://[2001:db8::1]:8000"],
  ] as const)("uses the selected scheme and fixed API port for %s %s", (scheme, address, fallback, expected) => {
    expect(resolvePanelApiAddress(scheme, address, fallback)).toBe(expected);
  });

  it.each(["https://name:password@panel.example.com", "http://@panel.example.com", "ftp://panel.example.com", "//panel.example.com", "invalid host", "https://http://panel.example.com", "panel.example.com:", "panel.example.com?token=secret", "panel.example.com#hidden", "panel.example.com:65536", "panel.example.com\\@other.example", ""])("rejects malformed or credential-bearing addresses: %s", (raw) => {
    expect(resolvePanelApiAddress("http", raw, "")).toBeUndefined();
  });

  it("requires a domain for the HTTPS certificate", () => {
    expect(resolvePanelApiAddress("https", "198.51.100.10", "")).toBeUndefined();
    expect(resolvePanelApiAddress("https", "[2001:db8::1]", "")).toBeUndefined();
  });
});

describe("node address defaults", () => {
  it("uses the managed certificate hostname and fixed HTTPS origin ahead of a server IP", () => {
    const got = panelApiDefaults("https://panel.example.test:8000", "198.51.100.10");
    expect(got).toEqual({ host: "panel.example.test", scheme: "https" });
    expect(resolvePanelApiAddress(got.scheme, got.host, "")).toEqual("https://panel.example.test:8000");
  });

  it("uses the detected server IP when no usable HTTPS origin was configured", () => {
    expect(panelApiDefaults("https://198.51.100.10:8000", "", "198.51.100.11")).toEqual({
      host: "198.51.100.11",
      scheme: "http",
    });
  });
});
