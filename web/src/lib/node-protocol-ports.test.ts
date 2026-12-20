import { describe, expect, it } from "vitest";
import { nodeProtocolPortLines, nodeProtocolPortsSummary } from "./node-protocol-ports";
import type { Node } from "@/types/api";

function baseNode(overrides: Partial<Node> = {}): Node {
  return {
    id: 2,
    name: "edge-de",
    region: "de",
    public_endpoint: "203.0.113.9",
    agent_endpoint: "http://203.0.113.9:8090",
    status: "active",
    hmac_key_id: "k1",
    last_heartbeat_at: null,
    metrics: { details: { installed_protocols: ["openvpn", "wireguard"] } },
    openvpn_port: 1194,
    openvpn_transport: "udp",
    wireguard_port: 51821,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    ...overrides,
  };
}

describe("nodeProtocolPortLines", () => {
  it("formats configured openvpn and wireguard ports", () => {
    const lines = nodeProtocolPortLines(baseNode());
    expect(lines.map((l) => l.id)).toEqual(["openvpn", "wireguard"]);
    expect(lines[0]?.text).toBe("1194/udp");
    expect(lines[1]?.text).toBe("51821/udp");
  });

  it("shows anyconnect tcp and udp", () => {
    const lines = nodeProtocolPortLines(
      baseNode({
        metrics: { details: { installed_protocols: ["anyconnect"] } },
        openvpn_port: null,
        wireguard_port: null,
        anyconnect_port: 4443,
        anyconnect_port_udp: 4444,
      }),
    );
    expect(lines[0]?.text).toBe("4443/tcp · 4444/udp");
  });

  it("uses panel default flag when installed without stored port", () => {
    const lines = nodeProtocolPortLines(
      baseNode({
        openvpn_port: null,
        openvpn_transport: null,
        wireguard_port: null,
        metrics: { details: { installed_protocols: ["openvpn"] } },
      }),
    );
    expect(lines[0]?.usesPanelDefault).toBe(true);
    expect(lines[0]?.text).toBe("");
  });
});

describe("nodeProtocolPortsSummary", () => {
  it("joins badge and port text", () => {
    const lines = nodeProtocolPortLines(baseNode());
    expect(nodeProtocolPortsSummary(lines, "default")).toContain("OVPN 1194/udp");
  });
});

describe("nodeProtocolPortLines dual openvpn", () => {
  it("formats both udp and tcp ports when openvpn_transport is both", () => {
    const lines = nodeProtocolPortLines({
      id: 2,
      name: "eu-1",
      region: "de",
      address: "198.51.100.10",
      status: "active",
      is_main: false,
      protocols: ["openvpn"],
      openvpn_port: 1194,
      openvpn_tcp_port: 443,
      openvpn_transport: "both",
    } as never);
    const ovpn = lines.find((l) => l.id === "openvpn");
    expect(ovpn?.text).toBe("1194/udp · 443/tcp");
  });
});
