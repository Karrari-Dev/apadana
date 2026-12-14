import { describe, expect, it } from "vitest";
import { goUsersAddress, goUsersFilters } from "./go-users-filters";

describe("Go Users URL values", () => {
  it("drops values that cannot be sent to the Go list endpoint", () => {
    const params = new URLSearchParams("page=20002&owner=0&status=disabled,expired&protocol=l2tp");
    expect(goUsersFilters(params, true)).toEqual({ page: 1, owner: "mine", status: "disabled,expired", protocol: "l2tp", username: "", online: false });
    params.set("page", "20001");
    params.set("username", "a".repeat(97));
    expect(goUsersFilters(params, true)).toMatchObject({ page: 20001, username: "" });
    params.set("username", "\0");
    expect(goUsersFilters(params, true).username).toBe("");
  });
  it("keeps ownership and the regular status and online filters in the URL", () => {
    const filters = goUsersFilters(new URLSearchParams("owner=12&username=alice&protocol=wireguard&status=expired&page=3"), true);
    expect(goUsersAddress("/users/", { ...filters, online: true })).toBe("/users/?username=alice&status=expired&protocol=wireguard&owner=12&online=true&page=3");
    expect(goUsersFilters(new URLSearchParams("owner=all&online=true"), false)).toMatchObject({ owner: "mine", online: true });
  });
});
