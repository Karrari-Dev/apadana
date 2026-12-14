import { describe, expect, it } from "vitest";
import {
  SESSION_PROTOCOL_FILTERS,
  countActiveSessionFilters,
  parseSessionListFilters,
  parseSessionProtocolFilter,
  serializeSessionListFilters,
  serializeSessionProtocolFilter,
} from "./sessions-list-filters";

describe("sessions list filters", () => {
  it("parses comma-separated protocols and ignores junk", () => {
    expect(parseSessionProtocolFilter("openvpn,wireguard")).toEqual(["openvpn", "wireguard"]);
    expect(parseSessionProtocolFilter("l2tp_ipsec,openvpn,pptp")).toEqual(["openvpn", "l2tp_ipsec"]);
    expect(parseSessionProtocolFilter("all")).toEqual([]);
    expect(parseSessionProtocolFilter(null)).toEqual([]);
  });

  it("serializes empty as all so the URL param is dropped", () => {
    expect(serializeSessionProtocolFilter(["openvpn", "l2tp_ipsec"])).toBe("openvpn,l2tp_ipsec");
    expect(serializeSessionProtocolFilter([])).toBe("all");
  });

  it("counts only applied filters for the badge", () => {
    expect(
      countActiveSessionFilters({
        protocols: ["openvpn", "wireguard"],
        node: "3",
        active: "all",
      }),
    ).toBe(4);
    expect(
      countActiveSessionFilters({
        protocols: [],
        node: "all",
        active: "active",
      }),
    ).toBe(0);
    expect(SESSION_PROTOCOL_FILTERS).toContain("l2tp_ipsec");
  });

  it("does not restore offsets, usernames, or node IDs rejected by the sessions API", () => {
    const oversized = new URLSearchParams({ page: "20002", username: "ش".repeat(49), node: "01" });
    expect(parseSessionListFilters(oversized.toString())).toMatchObject({ page: 1, username: "", node: "all" });
    expect(parseSessionListFilters("page=20001&node=3")).toMatchObject({ page: 20001, node: "3" });
  });

  it("round-trips list URL state and drops invalid params", () => {
    const qs = serializeSessionListFilters({
      page: 2,
      username: "alice",
      protocol: "openvpn,wireguard",
      node: "3",
      active: "all",
    });
    expect(parseSessionListFilters(`?${qs}`)).toEqual({
      page: 2,
      username: "alice",
      protocol: "openvpn,wireguard",
      node: "3",
      active: "all",
    });
    expect(
      serializeSessionListFilters({
        page: 1,
        username: "",
        protocol: "all",
        node: "all",
        active: "active",
      }),
    ).toBe("");
    expect(parseSessionListFilters("?protocol=pptp,openvpn&node=abc&active=nope&page=0")).toEqual({
      page: 1,
      username: "",
      protocol: "openvpn",
      node: "all",
      active: "active",
    });
  });
});
