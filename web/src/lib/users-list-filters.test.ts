import { describe, expect, it } from "vitest";
import {
  USER_PROTOCOL_FILTERS,
  USER_STATUS_FILTERS,
  countActiveUserFilters,
  parseCsvFilter,
  serializeCsvFilter,
  toggleFilterValue,
  usersListQueryKey,
} from "./users-list-filters";

describe("users list filters", () => {
  it("parses comma-separated protocol values and ignores junk", () => {
    expect(parseCsvFilter("openvpn,wireguard", USER_PROTOCOL_FILTERS)).toEqual([
      "openvpn",
      "wireguard",
    ]);
    expect(parseCsvFilter("wireguard,openvpn,pptp", USER_PROTOCOL_FILTERS)).toEqual([
      "openvpn",
      "wireguard",
    ]);
    expect(parseCsvFilter("all", USER_STATUS_FILTERS)).toEqual([]);
    expect(parseCsvFilter(null, USER_STATUS_FILTERS)).toEqual([]);
  });

  it("serializes empty as null so the URL param is dropped", () => {
    expect(serializeCsvFilter(["active", "expired"])).toBe("active,expired");
    expect(serializeCsvFilter([])).toBeNull();
  });

  it("toggles values without duplicates", () => {
    expect(toggleFilterValue(["openvpn"], "wireguard")).toEqual(["openvpn", "wireguard"]);
    expect(toggleFilterValue(["openvpn", "wireguard"], "openvpn")).toEqual(["wireguard"]);
  });

  it("counts only applied filters for the badge", () => {
    expect(
      countActiveUserFilters({
        statuses: ["active", "expired"],
        protocols: ["openvpn"],
        online: "yes",
        reseller: "12",
        isReseller: false,
      }),
    ).toBe(5);
    expect(
      countActiveUserFilters({
        statuses: [],
        protocols: [],
        online: "all",
        reseller: "mine",
        isReseller: false,
      }),
    ).toBe(0);
  });
});

describe("usersListQueryKey", () => {
  it("keeps shop and actor in the same slots the list hook uses", () => {
    expect(usersListQueryKey({ limit: 50, offset: 0 }, "owner")).toEqual([
      "users",
      "page",
      0,
      50,
      "",
      "all",
      "all",
      "all",
      "mine",
      "owner",
    ]);
    expect(usersListQueryKey({ limit: 50, offset: 50, reseller_id: 12 }, "owner")[8]).toBe(12);
  });
});
